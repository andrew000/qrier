//! Дерево Меркла файлу за схемою RFC 6962 §2.1 [Ref 46] з доменним розділенням листків і вузлів.
//!
//! ```text
//! leaf(d)    := H_tag("qrier 2026-11-25 merkle-leaf v1", d)
//! node(l, r) := H_tag("qrier 2026-11-25 merkle-node v1", l ‖ r)
//! root(D)    := leaf(D[0])                                   якщо |D| = 1
//! root(D)    := node(root(D[..k]), root(D[k..]))             k — найбільший степінь двійки, менший за |D|
//! ```
//!
//! Різні мітки (`H_tag` — тегований SHA-256, [`qrier_crypto::hash::tagged`]) не дають видати внутрішній вузол за листок: це атака другого прообразу на дерево
//! Меркла, від якої захищає доменне розділення RFC 6962.
//!
//! **Довжина доказу залежить від індексу.** Якщо кількість листків не є степенем двійки, дерево
//! незбалансоване: за 5 листків доказ листка 4 містить один хеш, а листків 0–3 по три. Тому очікувану
//! довжину дає [`proof_len`], і перевіряти її можна до читання самого доказу.

use qrier_crypto::hash::tagged;

const CONTEXT_LEAF: &str = "qrier 2026-11-25 merkle-leaf v1";
const CONTEXT_NODE: &str = "qrier 2026-11-25 merkle-node v1";

/// Хеш вузла дерева.
pub type Hash = [u8; 32];

/// Хеш листка: фрагмента файлу.
#[must_use]
pub fn leaf_hash(data: &[u8]) -> Hash {
    tagged(CONTEXT_LEAF, &[data])
}

/// Хеш внутрішнього вузла.
#[must_use]
pub fn node_hash(left: &Hash, right: &Hash) -> Hash {
    tagged(CONTEXT_NODE, &[left, right])
}

/// Найбільший степінь двійки, менший за `count`; `count` не менше 2.
const fn split(count: usize) -> usize {
    1 << (count - 1).ilog2()
}

/// Корінь дерева над хешами листків; `None` для порожнього списку.
#[must_use]
pub fn root(leaves: &[Hash]) -> Option<Hash> {
    match leaves {
        [] => None,
        [leaf] => Some(*leaf),
        _ => {
            let (left, right) = leaves.split_at(split(leaves.len()));
            Some(node_hash(&root(left)?, &root(right)?))
        }
    }
}

/// Кількість хешів у доказі листка `index` дерева з `count` листками; `None`, якщо індекс поза
/// деревом. Не виділяє пам'яті.
#[must_use]
pub fn proof_len(index: usize, count: usize) -> Option<usize> {
    if index >= count {
        return None;
    }
    let (mut index, mut count, mut len) = (index, count, 0);
    while count > 1 {
        let k = split(count);
        if index < k {
            count = k;
        } else {
            index -= k;
            count -= k;
        }
        len += 1;
    }
    Some(len)
}

/// Доказ листка: хеші-сусіди від листка до кореня, RFC 6962 §2.1.1; `None`, якщо індекс поза деревом.
#[must_use]
pub fn proof(leaves: &[Hash], index: usize) -> Option<Vec<Hash>> {
    let mut out = Vec::with_capacity(proof_len(index, leaves.len())?);
    collect_proof(leaves, index, &mut out)?;
    Some(out)
}

fn collect_proof(leaves: &[Hash], index: usize, out: &mut Vec<Hash>) -> Option<()> {
    if leaves.len() <= 1 {
        return Some(());
    }
    let (left, right) = leaves.split_at(split(leaves.len()));
    if index < left.len() {
        collect_proof(left, index, out)?;
        out.push(root(right)?);
    } else {
        collect_proof(right, index - left.len(), out)?;
        out.push(root(left)?);
    }
    Some(())
}

/// Обчислює корінь за листком і доказом. Повертає `None`, якщо індекс поза деревом або довжина
/// доказу не та: це перевіряється до першого хешування. Не виділяє пам'яті.
#[must_use]
pub fn root_from_proof(leaf: &Hash, index: usize, count: usize, proof: &[Hash]) -> Option<Hash> {
    if proof_len(index, count)? != proof.len() {
        return None;
    }
    Some(walk(leaf, index, count, proof))
}

/// Глибину обмежено довжиною доказу, яку вже перевірено.
fn walk(leaf: &Hash, index: usize, count: usize, proof: &[Hash]) -> Hash {
    let Some((sibling, rest)) = proof.split_last() else {
        return *leaf;
    };
    let k = split(count);
    if index < k {
        node_hash(&walk(leaf, index, k, rest), sibling)
    } else {
        node_hash(sibling, &walk(leaf, index - k, count - k, rest))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    fn leaves(count: usize) -> Vec<Hash> {
        (0..count)
            .map(|index| leaf_hash(&(index as u64).to_le_bytes()))
            .collect()
    }

    /// Форму дерева записано вручну за RFC 6962 §2.1, незалежно від рекурсії в `root`.
    #[test]
    fn tree_shape_follows_rfc_6962() {
        let l = leaves(8);
        let n01 = node_hash(&l[0], &l[1]);
        let n23 = node_hash(&l[2], &l[3]);
        let n45 = node_hash(&l[4], &l[5]);
        let n67 = node_hash(&l[6], &l[7]);
        let n0123 = node_hash(&n01, &n23);
        let cases: [(usize, Hash); 7] = [
            (1, l[0]),
            (2, n01),
            (3, node_hash(&n01, &l[2])),
            (4, n0123),
            (5, node_hash(&n0123, &l[4])),
            (7, node_hash(&n0123, &node_hash(&n45, &l[6]))),
            (8, node_hash(&n0123, &node_hash(&n45, &n67))),
        ];
        for (count, expected) in cases {
            assert_eq!(root(&l[..count]), Some(expected), "{count} листків");
        }
        assert_eq!(root(&[]), None);
    }

    /// Приклади доказів із форми дерева для незбалансованих випадків.
    #[test]
    fn proof_length_depends_on_the_index() {
        let by_index = |count: usize| -> Vec<usize> {
            (0..count).map(|i| proof_len(i, count).unwrap()).collect()
        };
        assert_eq!(by_index(1), [0]);
        assert_eq!(by_index(2), [1, 1]);
        assert_eq!(by_index(3), [2, 2, 1]);
        assert_eq!(by_index(4), [2, 2, 2, 2]);
        assert_eq!(by_index(5), [3, 3, 3, 3, 1]);
        assert_eq!(by_index(7), [3, 3, 3, 3, 3, 3, 2]);
        assert_eq!(proof_len(5, 5), None);
        assert_eq!(proof_len(0, 0), None);
        // Найбільший файл: 854 фрагменти, не більше 10 хешів.
        assert_eq!((0..854).map(|i| proof_len(i, 854).unwrap()).max(), Some(10));
    }

    #[test]
    fn proof_contains_the_expected_siblings() {
        let l = leaves(5);
        let n01 = node_hash(&l[0], &l[1]);
        let n23 = node_hash(&l[2], &l[3]);
        assert_eq!(proof(&l, 4).unwrap(), [node_hash(&n01, &n23)]);
        assert_eq!(proof(&l, 2).unwrap(), [l[3], n01, l[4]]);
        assert_eq!(proof(&l, 5), None);
    }

    #[test]
    fn every_proof_of_every_small_tree_verifies() {
        for count in 1..=40 {
            let l = leaves(count);
            let expected = root(&l).unwrap();
            for index in 0..count {
                let path = proof(&l, index).unwrap();
                assert_eq!(path.len(), proof_len(index, count).unwrap());
                assert_eq!(
                    root_from_proof(&l[index], index, count, &path),
                    Some(expected),
                    "листок {index} із {count}"
                );
            }
        }
    }

    #[test]
    fn wrong_leaf_index_count_or_sibling_is_rejected() {
        let count = 7;
        let l = leaves(count);
        let expected = Some(root(&l).unwrap());
        let path = proof(&l, 2).unwrap();
        assert_eq!(root_from_proof(&l[2], 2, count, &path), expected);

        // Чужий листок, зміщений індекс, змінений сусід. Кількість листків сама в корінь не входить
        // (лівому піддереву байдуже до правого), тому її прив'язує `file_len` у `cid`.
        assert_ne!(root_from_proof(&l[3], 2, count, &path), expected);
        assert_ne!(root_from_proof(&l[2], 3, count, &path), expected);
        let mut changed = path.clone();
        changed[1][0] ^= 1;
        assert_ne!(root_from_proof(&l[2], 2, count, &changed), expected);
    }

    #[test]
    fn proof_of_wrong_length_is_rejected() {
        let l = leaves(5);
        let path = proof(&l, 0).unwrap();
        assert_eq!(root_from_proof(&l[0], 0, 5, &path[..2]), None);
        let mut longer = path.clone();
        longer.push([0; 32]);
        assert_eq!(root_from_proof(&l[0], 0, 5, &longer), None);
        assert_eq!(root_from_proof(&l[0], 5, 5, &path), None);
        assert_eq!(root_from_proof(&l[4], 4, 5, &path), None);
    }

    /// Другий прообраз: блок `leaf(a) ‖ leaf(b)` виглядає як вхід вузла. Без доменного розділення
    /// він мав би той самий хеш, що й вузол, і дерево з одного листка мало б той самий корінь.
    #[test]
    fn leaf_that_looks_like_a_node_is_rejected() {
        let l = leaves(2);
        let target = root(&l).unwrap();
        let mut forged = Vec::new();
        forged.extend_from_slice(&l[0]);
        forged.extend_from_slice(&l[1]);

        assert_ne!(leaf_hash(&forged), node_hash(&l[0], &l[1]));
        assert_ne!(
            root_from_proof(&leaf_hash(&forged), 0, 1, &[]),
            Some(target)
        );
        // І в зворотний бік: вузол не можна подати як лист дерева більшої глибини.
        let four = leaves(4);
        let target = root(&four).unwrap();
        let inner = node_hash(&four[0], &four[1]);
        let mut forged = Vec::new();
        forged.extend_from_slice(&four[0]);
        forged.extend_from_slice(&four[1]);
        assert_ne!(leaf_hash(&forged), inner);
        let sibling = node_hash(&four[2], &four[3]);
        assert_ne!(
            root_from_proof(&leaf_hash(&forged), 0, 2, &[sibling]),
            Some(target)
        );
    }

    #[test]
    fn leaf_and_node_contexts_differ_from_a_plain_hash() {
        use sha2::{Digest, Sha256};

        let data = [0u8; 64];
        let plain: Hash = Sha256::digest(data).into();
        assert_ne!(leaf_hash(&data), plain);
        assert_ne!(node_hash(&[0; 32], &[0; 32]), plain);
    }

    proptest! {
        #![proptest_config(ProptestConfig {
            cases: 64,
            rng_seed: proptest::test_runner::RngSeed::Fixed(0x51_5249_4552),
            ..ProptestConfig::default()
        })]

        #[test]
        fn root_from_proof_never_panics(
            index in 0usize..4096,
            count in 0usize..4096,
            hashes in proptest::collection::vec(any::<[u8; 32]>(), 0..16),
        ) {
            let _ = root_from_proof(&[0; 32], index, count, &hashes);
        }
    }
}
