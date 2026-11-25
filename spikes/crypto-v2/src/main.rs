//! Виміри для `docs/research/crypto-v2.md`: SHA-256 проти BLAKE3, X-Wing проти нинішнього гібридного
//! KEM, Argon2id для відбитка. Запуск: `cargo run --release -- <hash|kem|argon2|all>`.
//!
//! Час — медіана повторів (`Instant`), однопотоково. Числа — порядок величин на машині виконавця,
//! не телефона.

use std::hint::black_box;
use std::time::{Duration, Instant};

use argon2::{Algorithm, Argon2, Params, Version};
use sha2::{Digest, Sha256};

fn median(mut samples: Vec<Duration>) -> Duration {
    samples.sort();
    samples[samples.len() / 2]
}

fn time<F: FnMut()>(repeats: usize, mut f: F) -> Duration {
    for _ in 0..repeats.min(3) {
        f();
    }
    median(
        (0..repeats)
            .map(|_| {
                let start = Instant::now();
                f();
                start.elapsed()
            })
            .collect(),
    )
}

fn us(d: Duration) -> f64 {
    d.as_secs_f64() * 1e6
}

/// Дерево Меркла за схемою `docs/research/crypto-v2.md` (розділ 2.2): листок і вузол з окремими
/// префіксами; непарний вузол рівня піднімається без змін (як у `qrier-bundle::merkle`).
fn merkle_sha256(chunks: &[&[u8]]) -> [u8; 32] {
    let mut level: Vec<[u8; 32]> = chunks
        .iter()
        .map(|c| {
            let mut h = Sha256::new();
            h.update(b"qrier 2027 merkle-leaf\0");
            h.update(c);
            h.finalize().into()
        })
        .collect();
    while level.len() > 1 {
        level = level
            .chunks(2)
            .map(|pair| match pair {
                [l, r] => {
                    let mut h = Sha256::new();
                    h.update(b"qrier 2027 merkle-node\0");
                    h.update(l);
                    h.update(r);
                    h.finalize().into()
                }
                [one] => *one,
                _ => unreachable!(),
            })
            .collect();
    }
    level[0]
}

fn merkle_blake3(chunks: &[&[u8]]) -> [u8; 32] {
    let mut level: Vec<[u8; 32]> = chunks
        .iter()
        .map(|c| {
            *blake3::Hasher::new_derive_key("qrier 2026-11-04 merkle-leaf v1")
                .update(c)
                .finalize()
                .as_bytes()
        })
        .collect();
    while level.len() > 1 {
        level = level
            .chunks(2)
            .map(|pair| match pair {
                [l, r] => *blake3::Hasher::new_derive_key("qrier 2026-11-04 merkle-node v1")
                    .update(l)
                    .update(r)
                    .finalize()
                    .as_bytes(),
                [one] => *one,
                _ => unreachable!(),
            })
            .collect();
    }
    level[0]
}

fn hash() {
    println!("## Хеші (однопотоково; blake3 без rayon)");
    let bundle = vec![0x5au8; 64 * 1024];
    let file = vec![0xa5u8; 2 * 1024 * 1024];
    let chunks: Vec<&[u8]> = file.chunks(60 * 1024).collect();
    let small = [7u8; 64];
    let identity = vec![3u8; 3200];
    let rows: Vec<(&str, Duration, Duration)> = vec![
        (
            "bundle 64 КіБ",
            time(2000, || {
                black_box(Sha256::digest(black_box(&bundle)));
            }),
            time(2000, || {
                black_box(blake3::hash(black_box(&bundle)));
            }),
        ),
        (
            "файл 2 МБ, дерево Меркла (35 листків по 60 КіБ)",
            time(200, || {
                black_box(merkle_sha256(black_box(&chunks)));
            }),
            time(200, || {
                black_box(merkle_blake3(black_box(&chunks)));
            }),
        ),
        (
            "3200 байтів (відкрита ідентичність → node_id)",
            time(20000, || {
                black_box(Sha256::digest(black_box(&identity)));
            }),
            time(20000, || {
                black_box(blake3::hash(black_box(&identity)));
            }),
        ),
        (
            "64 байти (тег, виведення ключа)",
            time(20000, || {
                black_box(Sha256::digest(black_box(&small)));
            }),
            time(20000, || {
                black_box(blake3::hash(black_box(&small)));
            }),
        ),
    ];
    println!("| Вхід | SHA-256, мкс | BLAKE3, мкс | SHA-256 / BLAKE3 | SHA-256, МБ/с |");
    println!("| --- | ---: | ---: | ---: | ---: |");
    for (name, s, b) in rows {
        let bytes = match name {
            n if n.starts_with("bundle") => 64.0 * 1024.0,
            n if n.starts_with("файл") => 2.0 * 1024.0 * 1024.0,
            n if n.starts_with("3200") => 3200.0,
            _ => 64.0,
        };
        println!(
            "| {name} | {:.2} | {:.2} | {:.2} | {:.0} |",
            us(s),
            us(b),
            us(s) / us(b),
            bytes / s.as_secs_f64() / 1e6
        );
    }
    #[cfg(target_arch = "x86_64")]
    println!(
        "\nSHA-NI (sha, sse4.1) у процесорі: {}",
        std::arch::is_x86_feature_detected!("sha") && std::arch::is_x86_feature_detected!("sse4.1")
    );
}

fn kem() {
    use x_wing::{
        Decapsulate, DecapsulationKeyRejectNonContrib, Encapsulate, Generate, TryDecapsulate,
    };
    println!("\n## KEM");
    let mut rng = rand_core::UnwrapErr(getrandom::SysRng);
    let dk = DecapsulationKeyRejectNonContrib::generate_from_rng(&mut rng);
    let ek = x_wing::Decapsulator::encapsulation_key(&dk).clone();
    let (ct, _) = ek.encapsulate_with_rng(&mut rng);
    let seed = [9u8; 32];
    let keygen = time(500, || {
        black_box(x_wing::DecapsulationKey::from(black_box(seed)));
    });
    let enc = time(500, || {
        black_box(ek.encapsulate_with_rng(&mut rng));
    });
    let dec = time(500, || {
        black_box(dk.try_decapsulate(black_box(&ct)).unwrap());
    });
    let plain = x_wing::DecapsulationKey::from(seed);
    let dec_plain = time(500, || {
        black_box(plain.decapsulate(black_box(&ct)));
    });
    println!("| X-Wing (x-wing 0.1.1) | мкс |");
    println!("| --- | ---: |");
    println!("| ключі з зерна 32 байти | {:.1} |", us(keygen));
    println!("| інкапсуляція | {:.1} |", us(enc));
    println!(
        "| декапсуляція (RejectNonContrib, з розгортанням зерна) | {:.1} |",
        us(dec)
    );
    println!("| декапсуляція (DecapsulationKey) | {:.1} |", us(dec_plain));

    let sk = qrier_crypto::HybridKemSecretKey::generate(&mut rng);
    let pk = sk.public_key().clone();
    let (hct, _) = pk.encapsulate(&mut rng).unwrap();
    let hseed = sk.to_seed();
    let hkeygen = time(500, || {
        black_box(qrier_crypto::HybridKemSecretKey::from_seed(black_box(
            &hseed,
        )));
    });
    let henc = time(500, || {
        black_box(pk.encapsulate(&mut rng).unwrap());
    });
    let hdec = time(500, || {
        black_box(sk.decapsulate(black_box(&hct)).unwrap());
    });
    println!("\n| Нинішній гібридний KEM (qrier-crypto, комбайнер BLAKE3) | мкс |");
    println!("| --- | ---: |");
    println!("| ключі з зерна 96 байтів | {:.1} |", us(hkeygen));
    println!("| інкапсуляція | {:.1} |", us(henc));
    println!(
        "| декапсуляція (розгорнутий ключ у пам'яті) | {:.1} |",
        us(hdec)
    );
}

fn argon2() {
    println!("\n## Argon2id для відбитка (вихід 11 байтів = 88 бітів, p = 1)");
    println!("| m, МіБ | t | мс (медіана 5) |");
    println!("| ---: | ---: | ---: |");
    let node_id = [0x11u8; 32];
    let salt = b"qrier fingerprint v1 2027";
    for (m_mib, t) in [
        (16u32, 1u32),
        (16, 3),
        (32, 2),
        (32, 3),
        (64, 1),
        (64, 2),
        (64, 3),
        (128, 1),
        (128, 2),
        (256, 1),
    ] {
        let params = Params::new(m_mib * 1024, t, 1, Some(11)).unwrap();
        let argon = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
        let mut out = [0u8; 11];
        let d = time(5, || {
            argon
                .hash_password_into(black_box(&node_id), salt, &mut out)
                .unwrap();
            black_box(&out);
        });
        println!("| {m_mib} | {t} | {:.0} |", d.as_secs_f64() * 1e3);
    }
}

fn main() {
    let what = std::env::args().nth(1).unwrap_or_else(|| "all".into());
    if what == "hash" || what == "all" {
        hash();
    }
    if what == "kem" || what == "all" {
        kem();
    }
    if what == "argon2" || what == "all" {
        argon2();
    }
}
