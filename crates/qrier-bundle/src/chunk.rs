//! Файли: поділ на фрагменти, перевірка кожного фрагмента й стан збирання.
//!
//! ```text
//! cid := BLAKE3-derive_key("qrier 2026-11-04 cid v1", root ‖ file_len (8, LE))
//! ```
//!
//! Прив'язка `file_len` не дає видати префікс за цілий файл. `cid` не залежить від адресата і лежить
//! під AEAD, тому кур'єр його не бачить. Кожен фрагмент несе свій доказ і перевіряється одразу, бо
//! кур'єри переносять фрагменти незалежно (ADR-0022).
//!
//! # Приклад
//!
//! ```
//! use qrier_bundle::{AssemblyLimits, FileAssembler, FileTree};
//!
//! let file = vec![7u8; 100_000];
//! let tree = FileTree::new(&file)?;
//! let mut assembler = FileAssembler::new(AssemblyLimits {
//!     max_files: 1,
//!     max_buffered_bytes: 1 << 20,
//! });
//! assembler.begin(*tree.cid(), tree.file_len())?;
//!
//! let (second, data) = tree.chunk(1)?;
//! assert!(assembler.push(&second, data)?.is_none());
//! let (first, data) = tree.chunk(0)?;
//! let assembled = assembler.push(&first, data)?.expect("усі фрагменти прийнято");
//! assert_eq!(&assembled.to_bytes()[..], &file[..]);
//! # Ok::<(), qrier_bundle::BundleError>(())
//! ```

use std::collections::BTreeMap;

use qrier_crypto::kdf::derive_key;
use zeroize::Zeroizing;

use crate::BundleError;
use crate::header::Flags;
use crate::merkle::{self, Hash};

const CONTEXT_CID: &str = "qrier 2026-11-04 cid v1";

/// Довжина фрагмента; останній фрагмент файлу може бути коротшим.
pub const CHUNK_LEN: usize = 61_440;
/// Найбільший файл, який ретранслюється мешем: 2 МіБ.
pub const MAX_MESH_FILE: u64 = 2 * 1024 * 1024;
/// Найбільший файл, який передається прямим лінком: 50 МіБ.
pub const MAX_DIRECT_FILE: u64 = 50 * 1024 * 1024;
/// Пріоритет bundle із фрагментом файлу.
pub const FILE_PRIORITY: u8 = 3;

/// Як дозволено передавати файл цього розміру.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FilePolicy {
    /// Ретранслюється мешем.
    Mesh,
    /// Лише прямим лінком: bundle мають прапорець `no_relay`.
    DirectOnly,
}

impl FilePolicy {
    /// Політика для файлу цієї довжини. Не залежить від самого файлу.
    ///
    /// # Помилки
    ///
    /// [`BundleError::EmptyFile`] для порожнього файлу, [`BundleError::TooLarge`] понад
    /// [`MAX_DIRECT_FILE`].
    pub const fn for_len(file_len: u64) -> Result<Self, BundleError> {
        if file_len == 0 {
            Err(BundleError::EmptyFile)
        } else if file_len <= MAX_MESH_FILE {
            Ok(Self::Mesh)
        } else if file_len <= MAX_DIRECT_FILE {
            Ok(Self::DirectOnly)
        } else {
            Err(BundleError::TooLarge)
        }
    }

    /// Прапорці bundle із фрагментом такого файлу.
    #[must_use]
    pub const fn flags(self) -> Flags {
        match self {
            Self::Mesh => Flags::NONE,
            Self::DirectOnly => Flags::NO_RELAY,
        }
    }
}

/// Ідентифікатор файлу: виводиться з кореня дерева і довжини.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Cid(pub [u8; 32]);

fn cid_of(root: &Hash, file_len: u64) -> Cid {
    Cid(*derive_key(CONTEXT_CID, &[root, &file_len.to_le_bytes()]))
}

/// Кількість фрагментів файлу дозволеної довжини. Менша за 2³² за межею [`MAX_DIRECT_FILE`].
fn chunk_count(file_len: u64) -> Result<usize, BundleError> {
    FilePolicy::for_len(file_len)?;
    usize::try_from(file_len.div_ceil(CHUNK_LEN as u64)).map_err(|_| BundleError::TooLarge)
}

/// Точна довжина фрагмента `index`; `index` менший за кількість фрагментів.
fn chunk_len(file_len: u64, index: usize, count: usize) -> usize {
    if index + 1 < count {
        CHUNK_LEN
    } else {
        let rest = file_len % CHUNK_LEN as u64;
        if rest == 0 {
            CHUNK_LEN
        } else {
            usize::try_from(rest).unwrap_or(CHUNK_LEN)
        }
    }
}

/// Метадані фрагмента: файл, позиція і доказ належності.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ChunkInfo {
    /// Файл.
    pub cid: Cid,
    /// Номер фрагмента від нуля.
    pub index: u32,
    /// Довжина всього файлу.
    pub file_len: u64,
    /// Хеші-сусіди від листка до кореня.
    pub proof: Vec<Hash>,
}

impl ChunkInfo {
    /// Найбільша довжина закодованих метаданих дозволеного файлу.
    pub(crate) const MAX_ENCODED_LEN: usize =
        32 + INDEX_VARINT + FILE_LEN_VARINT + PROOF_VARINT + MAX_PROOF_BYTES;

    /// Перевіряє форму: файл дозволеної довжини, індекс у межах файлу, довжину доказу й даних.
    /// Не хешує, не виділяє пам'яті й не дивиться на вміст доказу. Повертає індекс і кількість
    /// фрагментів.
    ///
    /// # Помилки
    ///
    /// [`BundleError::EmptyFile`] або [`BundleError::TooLarge`] за `file_len`,
    /// [`BundleError::InvalidChunk`] за решти.
    pub(crate) fn check_shape(
        index: u32,
        file_len: u64,
        proof_hashes: usize,
        data_len: usize,
    ) -> Result<(usize, usize), BundleError> {
        let count = chunk_count(file_len)?;
        let index = usize::try_from(index).map_err(|_| BundleError::InvalidChunk)?;
        if merkle::proof_len(index, count) != Some(proof_hashes)
            || data_len != chunk_len(file_len, index, count)
        {
            return Err(BundleError::InvalidChunk);
        }
        Ok((index, count))
    }

    /// Перевіряє фрагмент: форму, належність дереву і `cid`. Не виділяє пам'яті.
    ///
    /// # Помилки
    ///
    /// [`BundleError::InvalidChunk`], якщо фрагмент не належить цьому файлу;
    /// [`BundleError::EmptyFile`] або [`BundleError::TooLarge`] за `file_len`.
    pub fn verify(&self, data: &[u8]) -> Result<(), BundleError> {
        let (index, count) =
            Self::check_shape(self.index, self.file_len, self.proof.len(), data.len())?;
        let root = merkle::root_from_proof(&merkle::leaf_hash(data), index, count, &self.proof)
            .ok_or(BundleError::InvalidChunk)?;
        if cid_of(&root, self.file_len) != self.cid {
            return Err(BundleError::InvalidChunk);
        }
        Ok(())
    }
}

/// Найбільші довжини varint для дозволеного файлу: 854 фрагменти, 50 МіБ, 320 байтів доказу.
const INDEX_VARINT: usize = 2;
const FILE_LEN_VARINT: usize = 4;
const PROOF_VARINT: usize = 2;
/// Не більше 10 хешів за 854 фрагментів.
const MAX_PROOF_BYTES: usize = 10 * 32;

/// Дерево файлу в пам'яті. Файл не більший за [`MAX_DIRECT_FILE`].
#[derive(Debug)]
pub struct FileTree<'a> {
    file: &'a [u8],
    leaves: Vec<Hash>,
    cid: Cid,
}

impl<'a> FileTree<'a> {
    /// Будує дерево.
    ///
    /// # Помилки
    ///
    /// [`BundleError::EmptyFile`] для порожнього файлу, [`BundleError::TooLarge`] понад
    /// [`MAX_DIRECT_FILE`]. Довжина перевіряється до хешування.
    pub fn new(file: &'a [u8]) -> Result<Self, BundleError> {
        let file_len = file.len() as u64;
        FilePolicy::for_len(file_len)?;
        let leaves: Vec<Hash> = file.chunks(CHUNK_LEN).map(merkle::leaf_hash).collect();
        let root = merkle::root(&leaves).ok_or(BundleError::EmptyFile)?;
        Ok(Self {
            file,
            leaves,
            cid: cid_of(&root, file_len),
        })
    }

    /// Ідентифікатор файлу.
    #[must_use]
    pub const fn cid(&self) -> &Cid {
        &self.cid
    }

    /// Довжина файлу.
    #[must_use]
    pub const fn file_len(&self) -> u64 {
        self.file.len() as u64
    }

    /// Кількість фрагментів.
    #[must_use]
    pub fn chunk_count(&self) -> u32 {
        u32::try_from(self.leaves.len()).unwrap_or(u32::MAX)
    }

    /// Метадані і дані фрагмента.
    ///
    /// # Помилки
    ///
    /// [`BundleError::InvalidChunk`], якщо індекс поза файлом.
    pub fn chunk(&self, index: u32) -> Result<(ChunkInfo, &'a [u8]), BundleError> {
        let position = usize::try_from(index).map_err(|_| BundleError::InvalidChunk)?;
        let proof = merkle::proof(&self.leaves, position).ok_or(BundleError::InvalidChunk)?;
        let data = self
            .file
            .chunks(CHUNK_LEN)
            .nth(position)
            .ok_or(BundleError::InvalidChunk)?;
        let info = ChunkInfo {
            cid: self.cid,
            index,
            file_len: self.file_len(),
            proof,
        };
        Ok((info, data))
    }
}

/// Межі пам'яті стану збирання. Їх задає викликач, бо вони залежать від пристрою.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AssemblyLimits {
    /// Скільки файлів можна збирати одночасно.
    pub max_files: usize,
    /// Сума довжин файлів у стані збирання.
    pub max_buffered_bytes: u64,
}

struct PartialFile {
    file_len: u64,
    count: usize,
    received: u64,
    chunks: BTreeMap<u32, Zeroizing<Vec<u8>>>,
}

/// Зібраний файл: перевірені фрагменти по порядку. Запис на диск не потребує другого буфера.
pub struct AssembledFile {
    cid: Cid,
    file_len: u64,
    chunks: Vec<Zeroizing<Vec<u8>>>,
}

impl AssembledFile {
    /// Ідентифікатор файлу.
    #[must_use]
    pub const fn cid(&self) -> &Cid {
        &self.cid
    }

    /// Довжина файлу.
    #[must_use]
    pub const fn file_len(&self) -> u64 {
        self.file_len
    }

    /// Фрагменти по порядку.
    pub fn chunks(&self) -> impl Iterator<Item = &[u8]> {
        self.chunks.iter().map(|chunk| &chunk[..])
    }

    /// Копіює файл в один буфер: на цей час пам'ять подвоюється.
    #[must_use]
    pub fn to_bytes(&self) -> Zeroizing<Vec<u8>> {
        let mut out = Zeroizing::new(Vec::with_capacity(
            usize::try_from(self.file_len).unwrap_or(0),
        ));
        for chunk in self.chunks() {
            out.extend_from_slice(chunk);
        }
        out
    }
}

impl core::fmt::Debug for AssembledFile {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("AssembledFile")
            .field("cid", &self.cid)
            .field("file_len", &self.file_len)
            .finish_non_exhaustive()
    }
}

/// Стан збирання кількох файлів.
///
/// Файл починається лише явним [`begin`](Self::begin): `cid` приходить із повідомлення вищого
/// рівня, тому фрагмент незнайомого файлу місця не займає. `begin` резервує всю довжину файлу в
/// [`AssemblyLimits::max_buffered_bytes`], але пам'яті на неї не виділяє: пам'ять займають лише
/// перевірені фрагменти. Резервування не дає кільком напівзібраним файлам вичерпати межу так, що
/// жоден не зможе завершитися.
pub struct FileAssembler {
    limits: AssemblyLimits,
    files: BTreeMap<Cid, PartialFile>,
}

impl FileAssembler {
    /// Створює порожній стан.
    #[must_use]
    pub const fn new(limits: AssemblyLimits) -> Self {
        Self {
            limits,
            files: BTreeMap::new(),
        }
    }

    /// Починає збирання файлу. Повторний виклик із тими самими значеннями нічого не змінює.
    ///
    /// # Помилки
    ///
    /// [`BundleError::EmptyFile`] або [`BundleError::TooLarge`] за `file_len`;
    /// [`BundleError::InvalidChunk`], якщо цей `cid` уже збирається з іншою довжиною;
    /// [`BundleError::AssemblyLimit`] понад межі викликача.
    pub fn begin(&mut self, cid: Cid, file_len: u64) -> Result<(), BundleError> {
        let count = chunk_count(file_len)?;
        if let Some(existing) = self.files.get(&cid) {
            return if existing.file_len == file_len {
                Ok(())
            } else {
                Err(BundleError::InvalidChunk)
            };
        }
        let reserved = self.reserved_bytes().saturating_add(file_len);
        if self.files.len() >= self.limits.max_files || reserved > self.limits.max_buffered_bytes {
            return Err(BundleError::AssemblyLimit);
        }
        self.files.insert(
            cid,
            PartialFile {
                file_len,
                count,
                received: 0,
                chunks: BTreeMap::new(),
            },
        );
        Ok(())
    }

    /// Додає фрагмент. Повертає файл, коли прийнято всі фрагменти; дублікат нічого не змінює.
    /// Помилка не змінює стану.
    ///
    /// # Помилки
    ///
    /// [`BundleError::UnknownFile`], якщо збирання цього `cid` не почато, зокрема вже завершено;
    /// [`BundleError::InvalidChunk`], якщо фрагмент не належить файлу.
    pub fn push(
        &mut self,
        info: &ChunkInfo,
        data: &[u8],
    ) -> Result<Option<AssembledFile>, BundleError> {
        let file = self
            .files
            .get_mut(&info.cid)
            .ok_or(BundleError::UnknownFile)?;
        // `verify` звіряє `info` лише із самим собою, а кількість фрагментів задав `begin`.
        if info.file_len != file.file_len {
            return Err(BundleError::InvalidChunk);
        }
        info.verify(data)?;
        if file.chunks.contains_key(&info.index) {
            return Ok(None);
        }
        file.chunks
            .insert(info.index, Zeroizing::new(data.to_vec()));
        file.received += data.len() as u64;
        if file.chunks.len() < file.count {
            return Ok(None);
        }
        let Some(file) = self.files.remove(&info.cid) else {
            return Ok(None);
        };
        Ok(Some(AssembledFile {
            cid: info.cid,
            file_len: file.file_len,
            chunks: file.chunks.into_values().collect(),
        }))
    }

    /// Скидає збирання файлу: звільняє його фрагменти й резервування.
    pub fn reset(&mut self, cid: &Cid) {
        self.files.remove(cid);
    }

    /// Номери ще не отриманих фрагментів; `None`, якщо цей файл не збирається.
    #[must_use]
    pub fn missing(&self, cid: &Cid) -> Option<Vec<u32>> {
        let file = self.files.get(cid)?;
        Some(
            (0..u32::try_from(file.count).unwrap_or(u32::MAX))
                .filter(|index| !file.chunks.contains_key(index))
                .collect(),
        )
    }

    /// Кількість файлів у збиранні.
    #[must_use]
    pub fn file_count(&self) -> usize {
        self.files.len()
    }

    /// Скільки байтів фрагментів зараз у пам'яті.
    #[must_use]
    pub fn buffered_bytes(&self) -> u64 {
        self.files.values().map(|file| file.received).sum()
    }

    /// Сума довжин файлів, для яких зарезервовано місце.
    #[must_use]
    pub fn reserved_bytes(&self) -> u64 {
        self.files.values().map(|file| file.file_len).sum()
    }
}

impl core::fmt::Debug for FileAssembler {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("FileAssembler")
            .field("limits", &self.limits)
            .field("files", &self.files.len())
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_rng::TestRng;
    use proptest::prelude::*;

    const ROOMY: AssemblyLimits = AssemblyLimits {
        max_files: 4,
        max_buffered_bytes: MAX_DIRECT_FILE * 4,
    };

    fn file(len: usize, label: &[u8]) -> Vec<u8> {
        let mut out = vec![0u8; len];
        TestRng::new(label).fill_bytes(&mut out);
        out
    }

    #[test]
    fn policy_boundaries() {
        assert_eq!(FilePolicy::for_len(0), Err(BundleError::EmptyFile));
        assert_eq!(FilePolicy::for_len(1), Ok(FilePolicy::Mesh));
        assert_eq!(FilePolicy::for_len(MAX_MESH_FILE), Ok(FilePolicy::Mesh));
        assert_eq!(
            FilePolicy::for_len(MAX_MESH_FILE + 1),
            Ok(FilePolicy::DirectOnly)
        );
        assert_eq!(
            FilePolicy::for_len(MAX_DIRECT_FILE),
            Ok(FilePolicy::DirectOnly)
        );
        assert_eq!(
            FilePolicy::for_len(MAX_DIRECT_FILE + 1),
            Err(BundleError::TooLarge)
        );
        assert_eq!(FilePolicy::for_len(u64::MAX), Err(BundleError::TooLarge));
        assert!(!FilePolicy::Mesh.flags().no_relay());
        assert!(FilePolicy::DirectOnly.flags().no_relay());
    }

    #[test]
    fn limits_give_35_and_854_chunks() {
        assert_eq!(chunk_count(MAX_MESH_FILE).unwrap(), 35);
        assert_eq!(chunk_count(MAX_DIRECT_FILE).unwrap(), 854);
    }

    #[test]
    fn every_size_around_the_chunk_boundary_round_trips() {
        for len in [
            1,
            CHUNK_LEN - 1,
            CHUNK_LEN,
            CHUNK_LEN + 1,
            2 * CHUNK_LEN - 1,
            2 * CHUNK_LEN,
            2 * CHUNK_LEN + 1,
            5 * CHUNK_LEN + 7,
        ] {
            let content = file(len, &len.to_le_bytes());
            let tree = FileTree::new(&content).unwrap();
            assert_eq!(tree.chunk_count() as usize, len.div_ceil(CHUNK_LEN));
            let mut assembler = FileAssembler::new(ROOMY);
            assembler.begin(*tree.cid(), tree.file_len()).unwrap();
            let mut done = None;
            for index in 0..tree.chunk_count() {
                let (info, data) = tree.chunk(index).unwrap();
                assert_eq!(info.index, index);
                info.verify(data).unwrap();
                done = assembler.push(&info, data).unwrap();
            }
            let done = done.expect("останній фрагмент завершує файл");
            assert_eq!(&done.to_bytes()[..], &content[..], "довжина {len}");
            assert_eq!(done.file_len(), len as u64);
            assert_eq!(done.cid(), tree.cid());
            assert_eq!(assembler.file_count(), 0);
        }
    }

    /// Обов'язковий тест власника: довільний порядок із дублікатами.
    #[test]
    fn file_assembles_in_any_order_with_duplicates() {
        let content = file(9 * CHUNK_LEN + 123, b"shuffled");
        let tree = FileTree::new(&content).unwrap();
        let mut assembler = FileAssembler::new(ROOMY);
        assembler.begin(*tree.cid(), tree.file_len()).unwrap();

        let order = [7u32, 2, 2, 9, 0, 7, 5, 1, 9, 3, 8, 0, 4, 6];
        let mut done = None;
        for (step, index) in order.into_iter().enumerate() {
            assert!(done.is_none(), "файл завершено передчасно на кроці {step}");
            let before = assembler.buffered_bytes();
            let (info, data) = tree.chunk(index).unwrap();
            let duplicate = order[..step].contains(&index);
            done = assembler.push(&info, data).unwrap();
            if duplicate {
                assert_eq!(
                    assembler.buffered_bytes(),
                    before,
                    "дублікат не займає місця"
                );
            }
        }
        let done = done.expect("усі фрагменти прийнято");
        assert_eq!(&done.to_bytes()[..], &content[..]);
        let joined: Vec<u8> = done.chunks().flatten().copied().collect();
        assert_eq!(joined, content);
        assert_eq!(assembler.buffered_bytes(), 0);
    }

    /// Обов'язковий тест власника: чужий `cid` не потрапляє у стан збирання.
    #[test]
    fn chunk_of_a_foreign_cid_is_not_accepted() {
        let ours = file(2 * CHUNK_LEN, b"ours");
        let theirs = file(2 * CHUNK_LEN, b"theirs");
        let our_tree = FileTree::new(&ours).unwrap();
        let their_tree = FileTree::new(&theirs).unwrap();
        let mut assembler = FileAssembler::new(ROOMY);
        assembler
            .begin(*our_tree.cid(), our_tree.file_len())
            .unwrap();

        // Чинний фрагмент іншого файлу, збирання якого не починали.
        let (foreign, data) = their_tree.chunk(0).unwrap();
        foreign.verify(data).unwrap();
        assert_eq!(
            assembler.push(&foreign, data).unwrap_err(),
            BundleError::UnknownFile
        );
        assert_eq!(assembler.buffered_bytes(), 0);
        assert_eq!(assembler.file_count(), 1);

        // Той самий чужий фрагмент, у метаданих якого підставлено наш `cid`.
        let relabelled = ChunkInfo {
            cid: *our_tree.cid(),
            ..foreign
        };
        assert_eq!(
            assembler.push(&relabelled, data).unwrap_err(),
            BundleError::InvalidChunk
        );
        assert_eq!(assembler.buffered_bytes(), 0);
        assert_eq!(
            assembler.missing(our_tree.cid()).unwrap(),
            [0, 1],
            "стан збирання не змінився"
        );
    }

    #[test]
    fn tampering_with_any_part_of_a_chunk_is_rejected() {
        let content = file(5 * CHUNK_LEN + 9, b"tamper");
        let tree = FileTree::new(&content).unwrap();
        let (info, data) = tree.chunk(2).unwrap();
        info.verify(data).unwrap();

        let mut other_data = data.to_vec();
        other_data[100] ^= 1;
        assert_eq!(info.verify(&other_data), Err(BundleError::InvalidChunk));
        assert_eq!(info.verify(&data[1..]), Err(BundleError::InvalidChunk));

        let mut changed = info.clone();
        changed.proof[0][0] ^= 1;
        assert_eq!(changed.verify(data), Err(BundleError::InvalidChunk));

        let mut changed = info.clone();
        changed.cid.0[0] ^= 1;
        assert_eq!(changed.verify(data), Err(BundleError::InvalidChunk));

        // Переставлений індекс: дані тієї самої довжини, але інша позиція.
        let mut changed = info.clone();
        changed.index = 3;
        assert_eq!(changed.verify(data), Err(BundleError::InvalidChunk));
        let mut changed = info.clone();
        changed.index = 99;
        assert_eq!(changed.verify(data), Err(BundleError::InvalidChunk));

        // Доказ іншої глибини.
        let mut changed = info;
        changed.proof.pop();
        assert_eq!(changed.verify(data), Err(BundleError::InvalidChunk));
    }

    /// Префікс файлу не можна видати за цілий файл: `cid` прив'язує довжину.
    #[test]
    fn prefix_of_a_file_is_not_the_file() {
        let content = file(4 * CHUNK_LEN, b"prefix");
        let whole = FileTree::new(&content).unwrap();
        let prefix = FileTree::new(&content[..2 * CHUNK_LEN]).unwrap();
        assert_ne!(whole.cid(), prefix.cid());

        // Той самий корінь із двох фрагментів за іншої заявленої довжини дає інший cid.
        let (mut info, data) = prefix.chunk(0).unwrap();
        info.file_len = 2 * CHUNK_LEN as u64 - 1;
        assert_eq!(info.verify(data), Err(BundleError::InvalidChunk));
        let (mut info, data) = prefix.chunk(1).unwrap();
        info.file_len = 2 * CHUNK_LEN as u64 - 1;
        assert_eq!(info.verify(&data[1..]), Err(BundleError::InvalidChunk));
    }

    /// Другий прообраз на рівні фрагмента: блок `leaf(a) ‖ leaf(b)` подано як єдиний фрагмент файлу
    /// з чинним для цієї довжини `cid`. Захищає лише доменне розділення: `cid` тут не заважає.
    #[test]
    fn inner_node_cannot_be_presented_as_a_chunk() {
        let content = file(2 * CHUNK_LEN, b"second preimage");
        let leaves: Vec<Hash> = content.chunks(CHUNK_LEN).map(merkle::leaf_hash).collect();
        let root = merkle::root(&leaves).unwrap();

        let mut forged = Vec::new();
        forged.extend_from_slice(&leaves[0]);
        forged.extend_from_slice(&leaves[1]);
        let info = ChunkInfo {
            cid: cid_of(&root, forged.len() as u64),
            index: 0,
            file_len: forged.len() as u64,
            proof: Vec::new(),
        };
        assert_eq!(info.verify(&forged), Err(BundleError::InvalidChunk));
    }

    #[test]
    fn largest_file_builds_and_its_last_chunk_verifies() {
        let content = vec![1u8; usize::try_from(MAX_DIRECT_FILE).unwrap()];
        let tree = FileTree::new(&content).unwrap();
        assert_eq!(tree.chunk_count(), 854);
        for index in [0, 853] {
            let (info, data) = tree.chunk(index).unwrap();
            info.verify(data).unwrap();
        }
        assert_eq!(tree.chunk(854).unwrap_err(), BundleError::InvalidChunk);
    }

    #[test]
    fn last_chunk_must_have_the_exact_length() {
        let content = file(CHUNK_LEN + 10, b"last");
        let tree = FileTree::new(&content).unwrap();
        let (info, data) = tree.chunk(1).unwrap();
        assert_eq!(data.len(), 10);
        let mut longer = data.to_vec();
        longer.push(0);
        assert_eq!(info.verify(&longer), Err(BundleError::InvalidChunk));

        // Рівно кратний файл: останній фрагмент повний.
        let content = file(2 * CHUNK_LEN, b"multiple");
        let tree = FileTree::new(&content).unwrap();
        let (info, data) = tree.chunk(1).unwrap();
        assert_eq!(data.len(), CHUNK_LEN);
        info.verify(data).unwrap();
    }

    #[test]
    fn boundary_files_build_and_oversized_lengths_are_refused() {
        let empty: &[u8] = &[];
        assert_eq!(FileTree::new(empty).unwrap_err(), BundleError::EmptyFile);
        let mesh = vec![1u8; usize::try_from(MAX_MESH_FILE).unwrap()];
        assert_eq!(FileTree::new(&mesh).unwrap().chunk_count(), 35);

        let mut assembler = FileAssembler::new(ROOMY);
        let cid = Cid([9; 32]);
        assert_eq!(assembler.begin(cid, 0), Err(BundleError::EmptyFile));
        assert_eq!(
            assembler.begin(cid, MAX_DIRECT_FILE + 1),
            Err(BundleError::TooLarge)
        );
        assert_eq!(assembler.file_count(), 0);
        assembler.begin(cid, MAX_DIRECT_FILE).unwrap();
        assert_eq!(assembler.reserved_bytes(), MAX_DIRECT_FILE);
        assert_eq!(assembler.buffered_bytes(), 0);
    }

    /// Обидві межі задає викликач, і кожна зупиняє `begin` окремо.
    #[test]
    fn caller_limits_stop_begin() {
        let mut files = FileAssembler::new(AssemblyLimits {
            max_files: 2,
            max_buffered_bytes: u64::MAX,
        });
        files.begin(Cid([1; 32]), 10).unwrap();
        files.begin(Cid([2; 32]), 10).unwrap();
        assert_eq!(
            files.begin(Cid([3; 32]), 10),
            Err(BundleError::AssemblyLimit)
        );
        // Повторний `begin` не є новим файлом.
        files.begin(Cid([2; 32]), 10).unwrap();
        files.reset(&Cid([1; 32]));
        files.begin(Cid([3; 32]), 10).unwrap();

        let mut bytes = FileAssembler::new(AssemblyLimits {
            max_files: 100,
            max_buffered_bytes: 100,
        });
        bytes.begin(Cid([1; 32]), 60).unwrap();
        bytes.begin(Cid([2; 32]), 40).unwrap();
        assert_eq!(bytes.reserved_bytes(), 100);
        assert_eq!(
            bytes.begin(Cid([3; 32]), 1),
            Err(BundleError::AssemblyLimit)
        );
        bytes.reset(&Cid([2; 32]));
        assert_eq!(
            bytes.begin(Cid([3; 32]), 41),
            Err(BundleError::AssemblyLimit)
        );
        bytes.begin(Cid([3; 32]), 40).unwrap();
    }

    #[test]
    fn begin_with_another_length_is_rejected() {
        let mut assembler = FileAssembler::new(ROOMY);
        let cid = Cid([1; 32]);
        assembler.begin(cid, 10).unwrap();
        assert_eq!(assembler.begin(cid, 11), Err(BundleError::InvalidChunk));
        assert_eq!(assembler.reserved_bytes(), 10);
    }

    /// `begin` із неправильною довжиною не повинен дати «зібраного» файлу з чинних фрагментів.
    #[test]
    fn chunk_of_a_file_of_another_length_is_rejected() {
        let content = file(2 * CHUNK_LEN, b"declared length");
        let tree = FileTree::new(&content).unwrap();
        let mut assembler = FileAssembler::new(ROOMY);
        assembler.begin(*tree.cid(), CHUNK_LEN as u64).unwrap();
        for index in 0..2 {
            let (info, data) = tree.chunk(index).unwrap();
            info.verify(data).unwrap();
            assert_eq!(
                assembler.push(&info, data).unwrap_err(),
                BundleError::InvalidChunk
            );
        }
        assert_eq!(assembler.buffered_bytes(), 0);
        assert_eq!(assembler.missing(tree.cid()).unwrap(), [0]);
    }

    #[test]
    fn reset_frees_chunks_and_reservation() {
        let content = file(3 * CHUNK_LEN, b"reset");
        let tree = FileTree::new(&content).unwrap();
        let mut assembler = FileAssembler::new(ROOMY);
        assembler.begin(*tree.cid(), tree.file_len()).unwrap();
        let (info, data) = tree.chunk(1).unwrap();
        assembler.push(&info, data).unwrap();
        assert_eq!(assembler.buffered_bytes(), CHUNK_LEN as u64);
        assert_eq!(assembler.missing(tree.cid()).unwrap(), [0, 2]);

        assembler.reset(tree.cid());
        assert_eq!(assembler.buffered_bytes(), 0);
        assert_eq!(assembler.reserved_bytes(), 0);
        assert_eq!(assembler.file_count(), 0);
        assert_eq!(assembler.missing(tree.cid()), None);
        assert_eq!(
            assembler.push(&info, data).unwrap_err(),
            BundleError::UnknownFile
        );
    }

    #[test]
    fn completed_file_is_gone_and_a_late_duplicate_is_unknown() {
        let content = file(10, b"small");
        let tree = FileTree::new(&content).unwrap();
        let mut assembler = FileAssembler::new(ROOMY);
        assembler.begin(*tree.cid(), tree.file_len()).unwrap();
        let (info, data) = tree.chunk(0).unwrap();
        assert!(assembler.push(&info, data).unwrap().is_some());
        assert_eq!(
            assembler.push(&info, data).unwrap_err(),
            BundleError::UnknownFile
        );
        assert_eq!(assembler.reserved_bytes(), 0);
    }

    #[test]
    fn two_files_do_not_interfere() {
        let first = file(2 * CHUNK_LEN, b"first");
        let second = file(CHUNK_LEN + 1, b"second");
        let first_tree = FileTree::new(&first).unwrap();
        let second_tree = FileTree::new(&second).unwrap();
        let mut assembler = FileAssembler::new(ROOMY);
        assembler
            .begin(*first_tree.cid(), first_tree.file_len())
            .unwrap();
        assembler
            .begin(*second_tree.cid(), second_tree.file_len())
            .unwrap();

        let (info, data) = first_tree.chunk(0).unwrap();
        assert!(assembler.push(&info, data).unwrap().is_none());
        let (info, data) = second_tree.chunk(1).unwrap();
        assert!(assembler.push(&info, data).unwrap().is_none());
        let (info, data) = second_tree.chunk(0).unwrap();
        let done = assembler.push(&info, data).unwrap().unwrap();
        assert_eq!(&done.to_bytes()[..], &second[..]);
        assert_eq!(assembler.file_count(), 1);
        assert_eq!(assembler.buffered_bytes(), CHUNK_LEN as u64);
    }

    #[test]
    fn debug_does_not_show_the_content() {
        let content = vec![0xab; 10];
        let tree = FileTree::new(&content).unwrap();
        let mut assembler = FileAssembler::new(ROOMY);
        assembler.begin(*tree.cid(), 10).unwrap();
        let text = format!("{assembler:?}");
        assert!(!text.contains("171"));
        let (info, data) = tree.chunk(0).unwrap();
        let done = assembler.push(&info, data).unwrap().unwrap();
        assert!(!format!("{done:?}").contains("171, 171"));
    }

    proptest! {
        #![proptest_config(ProptestConfig {
            cases: 32,
            rng_seed: proptest::test_runner::RngSeed::Fixed(0x51_5249_4552),
            ..ProptestConfig::default()
        })]

        #[test]
        fn verify_never_panics(
            index in any::<u32>(),
            file_len in any::<u64>(),
            proof in proptest::collection::vec(any::<[u8; 32]>(), 0..12),
            data in proptest::collection::vec(any::<u8>(), 0..256),
        ) {
            let info = ChunkInfo { cid: Cid([0; 32]), index, file_len, proof };
            prop_assert!(info.verify(&data).is_err());
        }

        #[test]
        fn any_order_assembles(
            extra in 1usize..CHUNK_LEN,
            chunks in 1usize..6,
            seed in any::<u64>(),
        ) {
            let content = file((chunks - 1) * CHUNK_LEN + extra, &seed.to_le_bytes());
            let tree = FileTree::new(&content).unwrap();
            let mut order: Vec<u32> = (0..tree.chunk_count()).collect();
            let mut rng = TestRng::new(&seed.to_be_bytes());
            for position in (1..order.len()).rev() {
                let other = usize::try_from(rng.next_u64()).unwrap() % (position + 1);
                order.swap(position, other);
            }
            let mut assembler = FileAssembler::new(ROOMY);
            assembler.begin(*tree.cid(), tree.file_len()).unwrap();
            let mut done = None;
            for index in order {
                let (info, data) = tree.chunk(index).unwrap();
                done = assembler.push(&info, data).unwrap();
            }
            prop_assert_eq!(&done.unwrap().to_bytes()[..], &content[..]);
        }
    }
}
