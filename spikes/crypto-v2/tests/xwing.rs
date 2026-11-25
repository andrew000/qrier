//! X-Wing (крейт `x-wing` 0.1.1) проти векторів двох чернеток IETF і проти власної реалізації
//! за текстом специфікації (`docs/research/crypto-v2.md`, розділ 2.1).
//!
//! Вектори: `vectors/xwing-draft-11.json` (draft-connolly-cfrg-xwing-kem-11, додаток C),
//! `vectors/concrete-hybrid-kems-04-mlkem768-x25519.json` (draft-irtf-cfrg-concrete-hybrid-kems-04,
//! додаток B.2), `vectors/x-wing-crate-0.1.1.json` (файл тестів самого крейта).

use ml_kem::{
    Ciphertext as MlCiphertext, Decapsulate as _, DecapsulationKey as MlDk,
    EncapsulationKey as MlEk, Key as MlKey, KeyExport as _, MlKem768, Seed,
};
use serde_json::Value;
use sha3::digest::Update;
use sha3::{Digest, Sha3_256};
use shake::{ExtendableOutput, Shake256, XofReader};
use x_wing::{
    Ciphertext, Decapsulate, DecapsulationKey, DecapsulationKeyRejectNonContrib, EncapsulationKey,
    KeyExport, TryDecapsulate, TryKeyInit,
};
use x25519_dalek::{PublicKey, StaticSecret};

fn unhex(text: &str) -> Vec<u8> {
    assert!(text.len().is_multiple_of(2));
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
        .collect()
}

struct Vector {
    seed: Vec<u8>,
    pk: Vec<u8>,
    eseed: Vec<u8>,
    ct: Vec<u8>,
    ss: Vec<u8>,
    sk_pq: Option<Vec<u8>>,
    sk_t: Option<Vec<u8>>,
}

fn load(file: &str, names: [&str; 5]) -> Vec<Vector> {
    let text =
        std::fs::read_to_string(format!("{}/vectors/{file}", env!("CARGO_MANIFEST_DIR"))).unwrap();
    let list: Vec<Value> = serde_json::from_str(&text).unwrap();
    list.iter()
        .map(|v| {
            let field = |name: &str| unhex(v[name].as_str().unwrap());
            let opt = |name: &str| v.get(name).map(|x| unhex(x.as_str().unwrap()));
            Vector {
                seed: field(names[0]),
                pk: field(names[1]),
                eseed: field(names[2]),
                ct: field(names[3]),
                ss: field(names[4]),
                sk_pq: opt("decapsulation_key_pq"),
                sk_t: opt("decapsulation_key_t"),
            }
        })
        .collect()
}

fn all_vectors() -> Vec<(&'static str, Vector)> {
    let mut out = Vec::new();
    for v in load("xwing-draft-11.json", ["seed", "pk", "eseed", "ct", "ss"]) {
        out.push(("draft-connolly-cfrg-xwing-kem-11", v));
    }
    for v in load(
        "concrete-hybrid-kems-04-mlkem768-x25519.json",
        [
            "seed",
            "encapsulation_key",
            "randomness",
            "ciphertext",
            "shared_secret",
        ],
    ) {
        out.push(("draft-irtf-cfrg-concrete-hybrid-kems-04", v));
    }
    for v in load(
        "x-wing-crate-0.1.1.json",
        ["seed", "pk", "eseed", "ct", "ss"],
    ) {
        out.push(("x-wing 0.1.1 tests", v));
    }
    out
}

/// Власна реалізація X-Wing рядок у рядок за розділами 5.2–5.5 draft-11 на тих самих ml-kem,
/// x25519-dalek і sha3, що в Cargo.lock: незалежна від коду крейта перевірка.
mod reference {
    use super::*;

    pub fn expand(sk: &[u8]) -> ([u8; 64], [u8; 32]) {
        let mut shake = Shake256::default();
        shake.update(sk);
        let mut reader = shake.finalize_xof();
        let mut expanded = [0u8; 96];
        reader.read(&mut expanded);
        let mut m = [0u8; 64];
        m.copy_from_slice(&expanded[..64]);
        let mut x = [0u8; 32];
        x.copy_from_slice(&expanded[64..]);
        (m, x)
    }

    pub fn combiner(ss_m: &[u8], ss_x: &[u8], ct_x: &[u8], pk_x: &[u8]) -> [u8; 32] {
        let mut h = Sha3_256::new();
        Digest::update(&mut h, ss_m);
        Digest::update(&mut h, ss_x);
        Digest::update(&mut h, ct_x);
        Digest::update(&mut h, pk_x);
        Digest::update(&mut h, br"\.//^\");
        h.finalize().into()
    }

    pub fn public(sk: &[u8]) -> Vec<u8> {
        let (m, x) = expand(sk);
        let dk = MlDk::<MlKem768>::from_seed(Seed::from(m));
        let mut pk = dk.encapsulation_key().to_bytes().to_vec();
        pk.extend_from_slice(PublicKey::from(&StaticSecret::from(x)).as_bytes());
        pk
    }

    pub fn encapsulate(pk: &[u8], eseed: &[u8]) -> (Vec<u8>, [u8; 32]) {
        let ek = MlEk::<MlKem768>::new(&MlKey::<MlEk<MlKem768>>::try_from(&pk[..1184]).unwrap())
            .unwrap();
        let mut m = [0u8; 32];
        m.copy_from_slice(&eseed[..32]);
        let (ct_m, ss_m) = ek.encapsulate_deterministic(&m.into());
        let mut ek_x = [0u8; 32];
        ek_x.copy_from_slice(&eseed[32..64]);
        let ek_x = StaticSecret::from(ek_x);
        let ct_x = PublicKey::from(&ek_x);
        let mut pk_x = [0u8; 32];
        pk_x.copy_from_slice(&pk[1184..]);
        let ss_x = ek_x.diffie_hellman(&PublicKey::from(pk_x));
        let ss = combiner(&ss_m, ss_x.as_bytes(), ct_x.as_bytes(), &pk_x);
        let mut ct = ct_m.to_vec();
        ct.extend_from_slice(ct_x.as_bytes());
        (ct, ss)
    }

    pub fn decapsulate(sk: &[u8], ct: &[u8]) -> [u8; 32] {
        let (m, x) = expand(sk);
        let dk = MlDk::<MlKem768>::from_seed(Seed::from(m));
        let ss_m = dk.decapsulate(&MlCiphertext::<MlKem768>::try_from(&ct[..1088]).unwrap());
        let sk_x = StaticSecret::from(x);
        let pk_x = PublicKey::from(&sk_x);
        let mut ct_x = [0u8; 32];
        ct_x.copy_from_slice(&ct[1088..]);
        let ss_x = sk_x.diffie_hellman(&PublicKey::from(ct_x));
        combiner(&ss_m, ss_x.as_bytes(), &ct_x, pk_x.as_bytes())
    }
}

fn crate_keys(seed: &[u8]) -> (DecapsulationKey, DecapsulationKeyRejectNonContrib) {
    let sk: [u8; 32] = seed.try_into().unwrap();
    (
        DecapsulationKey::from(sk),
        DecapsulationKeyRejectNonContrib::from(sk),
    )
}

#[test]
fn crate_matches_every_vector() {
    let vectors = all_vectors();
    assert_eq!(vectors.len(), 3 + 10 + 3, "кількість векторів");
    for (source, v) in &vectors {
        let (dk, strict) = crate_keys(&v.seed);
        let pk = dk.encapsulation_key_bytes();
        assert_eq!(pk, v.pk, "{source}: ключ інкапсуляції");
        let ek = EncapsulationKey::try_from(&v.pk[..]).unwrap();
        let eseed: [u8; 64] = v.eseed[..].try_into().unwrap();
        let (ct, ss) = ek.encapsulate_deterministic(&eseed.into());
        assert_eq!(&ct[..], &v.ct[..], "{source}: шифротекст");
        assert_eq!(&ss[..], &v.ss[..], "{source}: секрет відправника");
        let ct = Ciphertext::try_from(&v.ct[..]).unwrap();
        assert_eq!(
            &dk.decapsulate(&ct)[..],
            &v.ss[..],
            "{source}: DecapsulationKey"
        );
        assert_eq!(
            &strict.try_decapsulate(&ct).unwrap()[..],
            &v.ss[..],
            "{source}: RejectNonContrib"
        );
        if let (Some(pq), Some(t)) = (&v.sk_pq, &v.sk_t) {
            let (m, x) = reference::expand(&v.seed);
            assert_eq!(&m[..], &pq[..], "{source}: підключ ML-KEM");
            assert_eq!(&x[..], &t[..], "{source}: підключ X25519");
        }
    }
}

#[test]
fn independent_reference_matches_every_vector() {
    for (source, v) in all_vectors() {
        assert_eq!(reference::public(&v.seed), v.pk, "{source}");
        let (ct, ss) = reference::encapsulate(&v.pk, &v.eseed);
        assert_eq!(ct, v.ct, "{source}");
        assert_eq!(&ss[..], &v.ss[..], "{source}");
        assert_eq!(
            &reference::decapsulate(&v.seed, &v.ct)[..],
            &v.ss[..],
            "{source}"
        );
    }
}

#[test]
fn the_crate_and_the_draft_vectors_are_the_same_three() {
    let draft = load("xwing-draft-11.json", ["seed", "pk", "eseed", "ct", "ss"]);
    let krate = load(
        "x-wing-crate-0.1.1.json",
        ["seed", "pk", "eseed", "ct", "ss"],
    );
    for (a, b) in draft.iter().zip(&krate) {
        assert_eq!(
            (&a.seed, &a.pk, &a.eseed, &a.ct, &a.ss),
            (&b.seed, &b.pk, &b.eseed, &b.ct, &b.ss)
        );
    }
}

#[test]
fn sizes() {
    assert_eq!(x_wing::ENCAPSULATION_KEY_SIZE, 1216);
    assert_eq!(x_wing::CIPHERTEXT_SIZE, 1120);
    assert_eq!(x_wing::DECAPSULATION_KEY_SIZE, 32);
    assert_eq!(x_wing::ENCAPSULATION_RANDOMNESS_SIZE, 64);
}

trait EkBytes {
    fn encapsulation_key_bytes(&self) -> Vec<u8>;
}

impl EkBytes for DecapsulationKey {
    fn encapsulation_key_bytes(&self) -> Vec<u8> {
        use x_wing::Decapsulator;
        self.encapsulation_key().to_bytes().to_vec()
    }
}

// ---------------------------------------------------------------------------------------------
// Нульовий секрет X25519.

const P: [u8; 32] = {
    // 2^255 - 19, little-endian
    let mut p = [0xffu8; 32];
    p[0] = 0xed;
    p[31] = 0x7f;
    p
};

fn add_small(base: [u8; 32], small: u8) -> [u8; 32] {
    let mut out = base;
    let mut carry = u16::from(small);
    for byte in &mut out {
        let sum = u16::from(*byte) + carry;
        *byte = sum as u8;
        carry = sum >> 8;
    }
    out
}

fn less_than_p(u: &[u8; 32]) -> bool {
    for i in (0..32).rev() {
        if u[i] != P[i] {
            return u[i] < P[i];
        }
    }
    false
}

/// Пропонована перевірка чужого відкритого ключа X25519 (картка, pre-key, заголовок ratchet,
/// шифротекст): одне канонічне кодування й не точка малого порядку. Друге — через обмін зі
/// сталим скаляром: затиснений скаляр кратний 8 і менший за порядки великих підгруп кривої та її
/// скруту, тож результат нульовий тоді й лише тоді, коли порядок точки ділить 8 (на кривій) або 4
/// (на скруті). Ключ відкритий, сталий час тут не потрібен.
fn x25519_public_ok(u: &[u8; 32]) -> bool {
    if u[31] & 0x80 != 0 || !less_than_p(u) {
        return false;
    }
    StaticSecret::from([0x42; 32])
        .diffie_hellman(&PublicKey::from(*u))
        .was_contributory()
}

/// Канонічні u точок малого порядку: 0 (порядок 2), 1 і p−1 (порядок 4, одна на кривій, друга на
/// скруті), дві точки порядку 8 на кривій (з EIGHT_TORSION curve25519-dalek).
fn small_order_canonical() -> Vec<[u8; 32]> {
    use curve25519_dalek::constants::EIGHT_TORSION;
    let mut p_minus_1 = P;
    p_minus_1[0] = 0xec;
    let mut out: Vec<[u8; 32]> = vec![[0; 32], add_small([0; 32], 1), p_minus_1];
    for point in EIGHT_TORSION {
        let u = point.to_montgomery().to_bytes();
        if !out.contains(&u) {
            out.push(u);
        }
    }
    out
}

/// Усі 32-байтові рядки, які X25519 зводить до точки малого порядку: канонічні, неканонічні u+p
/// (що вміщаються в 255 бітів) і всі вони з виставленим старшим бітом.
fn small_order_encodings() -> Vec<[u8; 32]> {
    let mut out = Vec::new();
    for u in small_order_canonical() {
        out.push(u);
        // u + p < 2^255 лише для u ≤ 18
        if u[1..].iter().all(|b| *b == 0) && u[0] <= 18 {
            out.push(add_small(P, u[0]));
        }
    }
    let high: Vec<[u8; 32]> = out
        .iter()
        .map(|u| {
            let mut v = *u;
            v[31] |= 0x80;
            v
        })
        .collect();
    out.extend(high);
    out
}

#[test]
fn small_order_encodings_are_exactly_fourteen_and_all_non_contributory() {
    let canonical = small_order_canonical();
    assert_eq!(canonical.len(), 5, "{canonical:02x?}");
    let all = small_order_encodings();
    assert_eq!(all.len(), 14);
    for u in &all {
        for scalar in [[1u8; 32], [0x42; 32], [0xa5; 32], [0xff; 32]] {
            let dh = StaticSecret::from(scalar).diffie_hellman(&PublicKey::from(*u));
            assert!(!dh.was_contributory(), "{u:02x?}");
        }
        assert!(!x25519_public_ok(u), "{u:02x?}");
    }
}

#[test]
fn every_non_canonical_encoding_is_rejected() {
    // u від p до 2^255 − 1: 19 значень; і будь-яке значення зі старшим бітом.
    for k in 0..19u8 {
        assert!(!x25519_public_ok(&add_small(P, k)), "p + {k}");
    }
    let mut key = *PublicKey::from(&StaticSecret::from([7u8; 32])).as_bytes();
    assert!(x25519_public_ok(&key));
    key[31] |= 0x80;
    assert!(!x25519_public_ok(&key));
}

#[test]
fn ordinary_keys_pass() {
    for i in 0..=255u8 {
        let key = PublicKey::from(&StaticSecret::from([i; 32]));
        assert!(x25519_public_ok(key.as_bytes()), "{i}");
    }
}

/// Одержувач: `DecapsulationKeyRejectNonContrib` відмовляє на кожному з 14 кодувань у `ct_X`,
/// а `DecapsulationKey` приймає (і дає секрет, у якому X25519 нічого не додав).
#[test]
fn receiver_rejects_every_small_order_ct_x() {
    let (dk, strict) = crate_keys(&[3u8; 32]);
    let ek = EncapsulationKey::try_from(&dk.encapsulation_key_bytes()[..]).unwrap();
    let (good, _) = ek.encapsulate_deterministic(&[9u8; 64].into());
    for u in small_order_encodings() {
        let mut ct = good.to_vec();
        ct[1088..].copy_from_slice(&u);
        let ct = Ciphertext::try_from(&ct[..]).unwrap();
        assert!(strict.try_decapsulate(&ct).is_err(), "{u:02x?}");
        let _accepted = dk.decapsulate(&ct);
    }
}

/// Відправник: крейт сам `pk_X` не перевіряє й інкапсулює на точку малого порядку без помилки,
/// а секрет тоді залежить лише від ML-KEM. Тому перевірка `pk_X` — наша, під час розбору ключа.
#[test]
fn sender_side_is_not_checked_by_the_crate() {
    let (dk, _) = crate_keys(&[5u8; 32]);
    let mut pk = dk.encapsulation_key_bytes();
    for u in small_order_encodings() {
        pk[1184..].copy_from_slice(&u);
        let ek = EncapsulationKey::try_from(&pk[..]).expect("крейт приймає будь-який pk_X");
        let (_ct, _ss) = ek.encapsulate_deterministic(&[1u8; 64].into());
        let pk_x: [u8; 32] = pk[1184..].try_into().unwrap();
        assert!(!x25519_public_ok(&pk_x));
    }
}

/// Неявне відхилення ML-KEM лишається: підмінений `ct_M` не дає помилки, лише інший секрет.
/// Помилку в протоколі дасть AEAD на виведеному ключі.
#[test]
fn tampered_ml_kem_ciphertext_gives_another_secret_without_error() {
    let (dk, strict) = crate_keys(&[11u8; 32]);
    let ek = EncapsulationKey::try_from(&dk.encapsulation_key_bytes()[..]).unwrap();
    let (ct, ss) = ek.encapsulate_deterministic(&[13u8; 64].into());
    for position in [0usize, 500, 1087] {
        let mut bad = ct.to_vec();
        bad[position] ^= 1;
        let bad = Ciphertext::try_from(&bad[..]).unwrap();
        let other = strict.try_decapsulate(&bad).expect("без помилки");
        assert_ne!(other, ss);
        assert_eq!(dk.decapsulate(&bad), other);
    }
}

/// Ключ інкапсуляції з неправильним модулем ML-KEM (FIPS 203 §7.2) крейт відкидає.
#[test]
fn ml_kem_modulus_check_on_parse() {
    let (dk, _) = crate_keys(&[17u8; 32]);
    let mut pk = dk.encapsulation_key_bytes();
    // перший коефіцієнт = 0xfff ≥ q = 3329
    pk[0] = 0xff;
    pk[1] |= 0x0f;
    assert!(
        EncapsulationKey::new(&x_wing::Key::<EncapsulationKey>::try_from(&pk[..]).unwrap())
            .is_err()
    );
}
