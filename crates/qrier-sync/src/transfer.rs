//! Збирання bundle із частин на боці отримувача. Один незавершений bundle на напрямок, тому
//! незібране займає щонайбільше 65 536 байтів і лише пам'ять (`docs/plan-sync.md` §9).

use qrier_bundle::{HEADER_LEN, SizeClass};

use crate::SyncError;
use crate::wire::Chunk;

const ID_AT: usize = 1;
const KIND_AT: usize = 33;
const DEST_TAG_AT: usize = 35;
const ACK_COMMIT_AT: usize = 67;
const CREATED_AT_AT: usize = 83;
const SIZE_CLASS_AT: usize = HEADER_LEN - 1;
const KIND_ACK: u8 = 3;

/// Поля заголовка, які потрібні до кінця передачі: сам bundle ще не перевірено, тому їм не можна
/// вірити далі, ніж на рішення про відмову. `Bundle::from_bytes` перевіряє все на цілому.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct HeaderView {
    pub(crate) id: [u8; 32],
    pub(crate) dest_tag: [u8; 16],
    pub(crate) ack_commit: [u8; 16],
    /// Час створення з заголовка: від його епохи рахується тег.
    pub(crate) created_at: u64,
    pub(crate) size: u32,
    pub(crate) is_ack: bool,
}

impl HeaderView {
    /// Читає поля зі сталих зміщень (`docs/protocol/bundle.md`).
    pub(crate) fn parse(first: &[u8]) -> Option<Self> {
        let header = first.get(..HEADER_LEN)?;
        let size = match header[SIZE_CLASS_AT] {
            0 => SizeClass::K1,
            1 => SizeClass::K4,
            2 => SizeClass::K16,
            3 => SizeClass::K64,
            _ => return None,
        };
        Some(Self {
            id: header[ID_AT..ID_AT + 32].try_into().ok()?,
            dest_tag: header[DEST_TAG_AT..DEST_TAG_AT + 16].try_into().ok()?,
            ack_commit: header[ACK_COMMIT_AT..ACK_COMMIT_AT + 16].try_into().ok()?,
            created_at: u64::from_le_bytes(
                header[CREATED_AT_AT..CREATED_AT_AT + 8].try_into().ok()?,
            ),
            size: u32::try_from(size.bytes()).ok()?,
            is_ack: header[KIND_AT] == KIND_ACK,
        })
    }
}

/// Що означає частина, яку щойно прочитано.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Step {
    /// Почалась нова передача; заголовок уже відомий.
    Started(HeaderView),
    /// Передача триває, або від неї вже відмовлено.
    Pending,
}

/// Завершений bundle, ще не розібраний.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Completed {
    pub(crate) transfer_id: u16,
    pub(crate) copies: u8,
    pub(crate) bytes: Vec<u8>,
}

#[derive(Debug)]
struct Open {
    transfer_id: u16,
    copies: u8,
    next_seq: u16,
    expected: usize,
    /// Скільки байтів прочитано, зокрема після відмови.
    read: usize,
    bytes: Vec<u8>,
    declined: bool,
}

/// Вхідні передачі одного напрямку. Noise тримає порядок, тому будь-яке відхилення є порушенням
/// формату: повторної передачі всередині зустрічі немає.
#[derive(Debug, Default)]
pub(crate) struct Assembly {
    open: Option<Open>,
    /// Номер наступної передачі; `None` після останнього можливого номера.
    next_id: Option<u16>,
    started: bool,
}

impl Assembly {
    fn expected_id(&self) -> Option<u16> {
        if self.started { self.next_id } else { Some(0) }
    }

    /// Приймає частину. Відмовлену передачу відправник може обірвати будь-де, тому її заміняє нова,
    /// а незавершену без відмови нова замінити не може.
    ///
    /// # Помилки
    ///
    /// [`SyncError::Malformed`], якщо частина йде поза передачею, не за порядком, або сума довжин
    /// не збігається з класом заголовка.
    pub(crate) fn push(
        &mut self,
        chunk: &Chunk<'_>,
    ) -> Result<(Step, Option<Completed>), SyncError> {
        let step = if chunk.seq == 0 {
            self.start(chunk)?
        } else {
            Step::Pending
        };
        let open = self.open.as_mut().ok_or(SyncError::Malformed)?;
        if open.transfer_id != chunk.transfer_id || open.next_seq != chunk.seq {
            return Err(SyncError::Malformed);
        }
        open.read += chunk.data.len();
        if open.read > open.expected || chunk.last != (open.read == open.expected) {
            return Err(SyncError::Malformed);
        }
        if !open.declined {
            open.bytes.extend_from_slice(chunk.data);
        }
        // Не переповнюється: кожна частина непорожня, перша містить заголовок, а сума обмежена.
        open.next_seq = open.next_seq.wrapping_add(1);
        if !chunk.last {
            return Ok((step, None));
        }
        let open = self.open.take().ok_or(SyncError::Malformed)?;
        let completed = (!open.declined).then_some(Completed {
            transfer_id: open.transfer_id,
            copies: open.copies,
            bytes: open.bytes,
        });
        Ok((step, completed))
    }

    fn start(&mut self, chunk: &Chunk<'_>) -> Result<Step, SyncError> {
        if self.open.as_ref().is_some_and(|open| !open.declined)
            || self.expected_id() != Some(chunk.transfer_id)
        {
            return Err(SyncError::Malformed);
        }
        let header = HeaderView::parse(chunk.data).ok_or(SyncError::Malformed)?;
        self.started = true;
        self.next_id = chunk.transfer_id.checked_add(1);
        self.open = Some(Open {
            transfer_id: chunk.transfer_id,
            copies: chunk.copies,
            next_seq: 0,
            expected: header.size as usize,
            read: 0,
            bytes: Vec::with_capacity(chunk.data.len()),
            declined: false,
        });
        Ok(Step::Started(header))
    }

    /// Відмовляє від відкритої передачі: уже прочитане звільняється, а частини в дорозі
    /// відкидаються без порушення.
    pub(crate) fn decline(&mut self, transfer_id: u16) {
        if let Some(open) = self.open.as_mut().filter(|o| o.transfer_id == transfer_id) {
            open.declined = true;
            open.bytes = Vec::new();
        }
    }

    /// Чи лишилась передача, яка мала б завершитися.
    pub(crate) fn has_unfinished(&self) -> bool {
        self.open.as_ref().is_some_and(|open| !open.declined)
    }

    /// Скільки байтів незібраного bundle займає пам'ять.
    #[cfg(test)]
    pub(crate) fn buffered(&self) -> usize {
        self.open.as_ref().map_or(0, |open| open.bytes.len())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Заголовок зі зміщеннями за `docs/protocol/bundle.md`: числа навмисно не через сталі коду, а
    /// `tests/transfer.rs` звіряє ті самі числа зі справжнім bundle.
    fn header(class: u8) -> Vec<u8> {
        let mut bytes = vec![0u8; HEADER_LEN];
        bytes[1] = 0xaa;
        bytes[32] = 0xab;
        bytes[33] = 2;
        bytes[35] = 0xbb;
        bytes[50] = 0xbc;
        bytes[67] = 0xcc;
        bytes[82] = 0xcd;
        bytes[83] = 0x11;
        bytes[90] = 0x22;
        bytes[97] = class;
        bytes
    }

    fn part(transfer_id: u16, seq: u16, last: bool, data: &[u8]) -> Chunk<'_> {
        Chunk {
            transfer_id,
            seq,
            last,
            copies: if seq == 0 { 3 } else { 0 },
            data,
        }
    }

    fn first_of(transfer_id: u16, data: &[u8]) -> Chunk<'_> {
        part(transfer_id, 0, false, data)
    }

    #[test]
    fn header_fields_are_read_from_their_offsets() {
        let view = HeaderView::parse(&header(1)).unwrap();
        assert_eq!((view.id[0], view.id[31]), (0xaa, 0xab));
        assert_eq!((view.dest_tag[0], view.dest_tag[15]), (0xbb, 0xbc));
        assert_eq!((view.ack_commit[0], view.ack_commit[15]), (0xcc, 0xcd));
        assert_eq!(view.created_at, 0x2200_0000_0000_0011);
        assert_eq!(view.size, 4_096);
        assert!(!view.is_ack);
        let mut ack = header(1);
        ack[33] = 3;
        assert!(HeaderView::parse(&ack).unwrap().is_ack);
        assert_eq!(HeaderView::parse(&header(0)).unwrap().size, 1_024);
        assert_eq!(HeaderView::parse(&header(2)).unwrap().size, 16_384);
        assert_eq!(HeaderView::parse(&header(3)).unwrap().size, 65_536);
        assert_eq!(HeaderView::parse(&header(4)), None);
        assert_eq!(HeaderView::parse(&header(0)[..HEADER_LEN - 1]), None);
    }

    #[test]
    fn a_bundle_comes_together_from_parts() {
        let mut assembly = Assembly::default();
        let start = header(0);
        let (step, done) = assembly.push(&first_of(0, &start)).unwrap();
        assert!(matches!(step, Step::Started(_)));
        assert_eq!(done, None);
        assert!(assembly.has_unfinished());
        assert_eq!(assembly.buffered(), HEADER_LEN);
        let middle = vec![1u8; 500];
        assert_eq!(
            assembly.push(&part(0, 1, false, &middle)).unwrap(),
            (Step::Pending, None)
        );
        let tail = vec![2u8; 1_024 - HEADER_LEN - 500];
        let (step, done) = assembly.push(&part(0, 2, true, &tail)).unwrap();
        assert_eq!(step, Step::Pending);
        let done = done.unwrap();
        assert_eq!(done.transfer_id, 0);
        assert_eq!(done.copies, 3);
        assert_eq!(done.bytes.len(), 1_024);
        assert_eq!(done.bytes[HEADER_LEN], 1);
        assert_eq!(done.bytes[1_023], 2);
        assert!(!assembly.has_unfinished());
    }

    #[test]
    fn a_whole_bundle_in_one_part_starts_and_ends_at_once() {
        let mut assembly = Assembly::default();
        let mut whole = header(0);
        whole.resize(1_024, 7);
        let (step, done) = assembly.push(&part(0, 0, true, &whole)).unwrap();
        assert!(matches!(step, Step::Started(_)));
        assert_eq!(done.unwrap().bytes, whole);
    }

    #[test]
    fn parts_outside_a_transfer_are_refused() {
        let mut assembly = Assembly::default();
        assert_eq!(
            assembly.push(&part(0, 1, false, &[1])),
            Err(SyncError::Malformed)
        );
        // Після завершення теж.
        let mut whole = header(0);
        whole.resize(1_024, 7);
        assembly.push(&part(0, 0, true, &whole)).unwrap();
        assert_eq!(
            assembly.push(&part(0, 1, false, &[1])),
            Err(SyncError::Malformed)
        );
    }

    #[test]
    fn numbers_must_follow_each_other() {
        let start = header(0);
        let mut assembly = Assembly::default();
        assert_eq!(
            assembly.push(&first_of(1, &start)),
            Err(SyncError::Malformed)
        );

        let mut assembly = Assembly::default();
        assembly.push(&first_of(0, &start)).unwrap();
        // Той самий номер частини, номер із майбутнього, чужа передача.
        for wrong in [part(0, 2, false, &[1]), part(1, 1, false, &[1])] {
            let mut copy = Assembly::default();
            copy.push(&first_of(0, &start)).unwrap();
            assert_eq!(copy.push(&wrong), Err(SyncError::Malformed));
        }
        // Повтор тієї самої частини.
        assembly.push(&part(0, 1, false, &[1])).unwrap();
        assert_eq!(
            assembly.push(&part(0, 1, false, &[1])),
            Err(SyncError::Malformed)
        );
    }

    #[test]
    fn a_second_start_needs_the_first_finished_or_declined() {
        let start = header(0);
        let mut assembly = Assembly::default();
        assembly.push(&first_of(0, &start)).unwrap();
        assert_eq!(
            assembly.push(&first_of(1, &start)),
            Err(SyncError::Malformed)
        );

        let mut assembly = Assembly::default();
        assembly.push(&first_of(0, &start)).unwrap();
        assembly.decline(0);
        assert_eq!(assembly.buffered(), 0);
        assert!(!assembly.has_unfinished());
        // Частина в дорозі відкидається.
        assert_eq!(
            assembly.push(&part(0, 1, false, &[1])).unwrap(),
            (Step::Pending, None)
        );
        assert_eq!(assembly.buffered(), 0);
        // Відправник дізнався про відмову й перейшов до наступного bundle.
        assert!(matches!(
            assembly.push(&first_of(1, &start)).unwrap().0,
            Step::Started(_)
        ));
        // Номер не можна повторити.
        let mut assembly = Assembly::default();
        assembly.push(&first_of(0, &start)).unwrap();
        assembly.decline(0);
        assert_eq!(
            assembly.push(&first_of(0, &start)),
            Err(SyncError::Malformed)
        );
    }

    #[test]
    fn a_declined_transfer_that_ends_gives_nothing() {
        let start = header(0);
        let mut assembly = Assembly::default();
        assembly.push(&first_of(0, &start)).unwrap();
        assembly.decline(0);
        let tail = vec![0u8; 1_024 - HEADER_LEN];
        assert_eq!(
            assembly.push(&part(0, 1, true, &tail)).unwrap(),
            (Step::Pending, None)
        );
        assert_eq!(
            assembly.push(&part(0, 2, false, &[1])),
            Err(SyncError::Malformed)
        );
    }

    #[test]
    fn declining_another_transfer_changes_nothing() {
        let start = header(0);
        let mut assembly = Assembly::default();
        assembly.push(&first_of(0, &start)).unwrap();
        assembly.decline(5);
        assert!(assembly.has_unfinished());
        assert_eq!(assembly.buffered(), HEADER_LEN);
    }

    #[test]
    fn length_must_equal_the_class_of_the_header() {
        let start = header(0);
        // Один байт понад клас.
        let mut assembly = Assembly::default();
        assembly.push(&first_of(0, &start)).unwrap();
        let too_long = vec![0u8; 1_024 - HEADER_LEN + 1];
        assert_eq!(
            assembly.push(&part(0, 1, true, &too_long)),
            Err(SyncError::Malformed)
        );
        // Останню частину позначено раніше.
        let mut assembly = Assembly::default();
        assembly.push(&first_of(0, &start)).unwrap();
        assert_eq!(
            assembly.push(&part(0, 1, true, &[1])),
            Err(SyncError::Malformed)
        );
        // Сума досягла класу, але позначки останньої немає.
        let mut assembly = Assembly::default();
        assembly.push(&first_of(0, &start)).unwrap();
        let exact = vec![0u8; 1_024 - HEADER_LEN];
        assert_eq!(
            assembly.push(&part(0, 1, false, &exact)),
            Err(SyncError::Malformed)
        );
        // Навіть після відмови сума не може вийти за межу.
        let mut assembly = Assembly::default();
        assembly.push(&first_of(0, &start)).unwrap();
        assembly.decline(0);
        assert_eq!(
            assembly.push(&part(0, 1, false, &too_long)),
            Err(SyncError::Malformed)
        );
    }

    #[test]
    fn a_first_part_without_a_whole_header_is_refused() {
        let short = &header(0)[..HEADER_LEN - 1];
        let mut assembly = Assembly::default();
        assert_eq!(
            assembly.push(&first_of(0, short)),
            Err(SyncError::Malformed)
        );
    }

    #[test]
    fn the_last_possible_byte_of_the_largest_class_in_single_byte_parts() {
        let start = header(3);
        let mut assembly = Assembly::default();
        assembly.push(&first_of(0, &start)).unwrap();
        let mut seq = 1u16;
        for _ in HEADER_LEN..65_535 {
            assert_eq!(
                assembly.push(&part(0, seq, false, &[9])).unwrap().1,
                None,
                "{seq}"
            );
            seq += 1;
        }
        // 65 536-й байт завершує bundle.
        let done = assembly.push(&part(0, seq, true, &[9])).unwrap().1.unwrap();
        assert_eq!(done.bytes.len(), 65_536);
        assert_eq!(usize::from(seq), 65_536 - HEADER_LEN);

        // Ще один байт замість завершення не проходить.
        let mut assembly = Assembly::default();
        assembly.push(&first_of(0, &start)).unwrap();
        let mut seq = 1u16;
        for _ in HEADER_LEN..65_536 - 1 {
            assembly.push(&part(0, seq, false, &[9])).unwrap();
            seq += 1;
        }
        assert_eq!(
            assembly.push(&part(0, seq, false, &[9, 9])),
            Err(SyncError::Malformed)
        );
    }

    #[test]
    fn the_last_transfer_number_ends_the_direction() {
        let mut assembly = Assembly {
            open: None,
            next_id: Some(u16::MAX),
            started: true,
        };
        let mut whole = header(0);
        whole.resize(1_024, 7);
        assembly.push(&part(u16::MAX, 0, true, &whole)).unwrap();
        assert_eq!(
            assembly.push(&part(0, 0, true, &whole)),
            Err(SyncError::Malformed)
        );
    }
}
