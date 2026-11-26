//! Вимір відбитка на пристрої (`docs/research/crypto-v2.md`, розділ 3.2): скільки триває Argon2id
//! відбитка з кожним рядком таблиці параметрів, скільки пам'яті бере процес і чи працює апаратний SHA-256.
//!
//! Агент телефонів не має, тож вимір запускає власник: `qrier-cli bench-fingerprint` на ПК і
//! «Діагностика → Виміряти відбиток» на Android. Профіль не потрібен.
//!
//! **Пам'ять** (лише Linux і Android, з `/proc/self/status`): перед кожним рядком пік скидається
//! (`/proc/self/clear_refs`, значення 5); `base` — `VmRSS` до рядка, `peak` — `VmHWM` після. Де скинути пік
//! не вдалося, `peak` — пік процесу від початку, і рядок це позначає. На інших ОС пам'ять не вимірюється.

use core::fmt::Write as _;
use std::time::{Duration, Instant};

use qrier_crypto::fingerprint::{FingerprintParams, fingerprint_bits_with};
use qrier_crypto::hash::tagged;
use qrier_crypto::{CryptoError, NodeId};

/// Рядки таблиці: пам'ять у МіБ і кількість проходів (`research/crypto-v2.md`, розділ 3.2).
pub const TABLE: [(u32, u32); 10] = [
    (16, 1),
    (16, 3),
    (32, 2),
    (32, 3),
    (64, 1),
    (64, 2),
    (64, 3),
    (128, 1),
    (128, 2),
    (256, 1),
];

/// Повторів на рядок за замовчуванням.
pub const REPEATS: u32 = 5;

/// Повторів SHA-256 на 64 КіБ.
const SHA_REPEATS: usize = 200;

/// Один рядок виміру.
#[derive(Clone, Debug, PartialEq)]
pub struct Row {
    /// Пам'ять Argon2id, МіБ.
    pub mem_mib: u32,
    /// Проходи.
    pub iterations: u32,
    /// Медіана, мс.
    pub median_ms: f64,
    /// Найкоротший повтор, мс.
    pub min_ms: f64,
    /// Найдовший повтор, мс.
    pub max_ms: f64,
    /// `VmRSS` до рядка, КіБ.
    pub base_kib: Option<u64>,
    /// `VmHWM` після рядка, КіБ.
    pub peak_kib: Option<u64>,
    /// Чи вдалося скинути пік перед рядком.
    pub peak_reset: bool,
}

/// Результат виміру.
#[derive(Clone, Debug, PartialEq)]
pub struct Report {
    /// Рядки в порядку таблиці.
    pub rows: Vec<Row>,
    /// Медіана SHA-256 (тегований хеш) на 64 КіБ, мкс.
    pub sha256_64k_us: f64,
    /// Повторів на рядок.
    pub repeats: u32,
    /// Ціль збірки: архітектура й ОС.
    pub target: String,
}

fn ms(duration: Duration) -> f64 {
    duration.as_secs_f64() * 1e3
}

fn median(samples: &mut [Duration]) -> Duration {
    samples.sort_unstable();
    samples[samples.len() / 2]
}

/// Виміряти. `rows` — пари (МіБ, проходи), зазвичай [`TABLE`]; `progress(done, total)` викликається
/// після кожного повтору.
///
/// # Помилки
///
/// [`CryptoError::InvalidEncoding`], якщо Argon2id не прийняв параметрів рядка.
pub fn fingerprint_bench(
    rows: &[(u32, u32)],
    repeats: u32,
    mut progress: impl FnMut(u32, u32),
) -> Result<Report, CryptoError> {
    let repeats = repeats.max(1);
    let node = NodeId::from_bytes([0x5a; 32]);
    let total = u32::try_from(rows.len())
        .unwrap_or(u32::MAX)
        .saturating_mul(repeats);
    let mut done = 0;
    let mut out = Vec::with_capacity(rows.len());
    for &(mem_mib, iterations) in rows {
        let params = FingerprintParams {
            mem_kib: mem_mib.saturating_mul(1024),
            iterations,
        };
        let peak_reset = memory::reset_peak();
        let base_kib = memory::field("VmRSS:");
        let mut samples = Vec::with_capacity(repeats as usize);
        for _ in 0..repeats {
            let start = Instant::now();
            let bits = fingerprint_bits_with(&node, params)?;
            samples.push(start.elapsed());
            core::hint::black_box(bits);
            done += 1;
            progress(done, total);
        }
        let peak_kib = memory::field("VmHWM:");
        let min = samples.iter().min().copied().unwrap_or_default();
        let max = samples.iter().max().copied().unwrap_or_default();
        out.push(Row {
            mem_mib,
            iterations,
            median_ms: ms(median(&mut samples)),
            min_ms: ms(min),
            max_ms: ms(max),
            base_kib,
            peak_kib,
            peak_reset,
        });
    }
    let block = vec![0xa5u8; 64 * 1024];
    let mut sha = Vec::with_capacity(SHA_REPEATS);
    for _ in 0..SHA_REPEATS {
        let start = Instant::now();
        core::hint::black_box(tagged("qrier bench", &[core::hint::black_box(&block)]));
        sha.push(start.elapsed());
    }
    Ok(Report {
        rows: out,
        sha256_64k_us: median(&mut sha).as_secs_f64() * 1e6,
        repeats,
        target: format!("{}-{}", std::env::consts::ARCH, std::env::consts::OS),
    })
}

impl Report {
    /// Таблиця Markdown для журналу діагностики й виводу CLI.
    #[must_use]
    pub fn to_text(&self) -> String {
        let mut text = String::new();
        let _ = writeln!(
            text,
            "# Вимір відбитка (Argon2id, p = 1, {} повторів на рядок, {})",
            self.repeats, self.target
        );
        let _ = writeln!(
            text,
            "| m, МіБ | t | медіана, мс | мін., мс | макс., мс | RSS до, МіБ | пік, МіБ |"
        );
        let _ = writeln!(text, "| ---: | ---: | ---: | ---: | ---: | ---: | ---: |");
        for row in &self.rows {
            let mib = |kib: Option<u64>| {
                kib.map_or_else(
                    || "—".to_owned(),
                    |kib| format!("{:.0}", kib as f64 / 1024.0),
                )
            };
            let peak = if row.peak_reset || row.peak_kib.is_none() {
                mib(row.peak_kib)
            } else {
                format!("{} (пік процесу)", mib(row.peak_kib))
            };
            let _ = writeln!(
                text,
                "| {} | {} | {:.0} | {:.0} | {:.0} | {} | {} |",
                row.mem_mib,
                row.iterations,
                row.median_ms,
                row.min_ms,
                row.max_ms,
                mib(row.base_kib),
                peak
            );
        }
        let _ = writeln!(
            text,
            "SHA-256 64 КіБ: {:.1} мкс (медіана {SHA_REPEATS})",
            self.sha256_64k_us
        );
        text
    }
}

#[cfg(any(target_os = "linux", target_os = "android"))]
mod memory {
    /// Скидає пік RSS процесу (`clear_refs`, значення 5, Linux ≥ 4.0).
    pub fn reset_peak() -> bool {
        std::fs::write("/proc/self/clear_refs", b"5").is_ok()
    }

    /// Значення поля `/proc/self/status` у КіБ.
    pub fn field(name: &str) -> Option<u64> {
        let status = std::fs::read_to_string("/proc/self/status").ok()?;
        status
            .lines()
            .find_map(|line| line.strip_prefix(name))
            .and_then(|rest| rest.trim().trim_end_matches("kB").trim().parse().ok())
    }
}

#[cfg(not(any(target_os = "linux", target_os = "android")))]
mod memory {
    pub fn reset_peak() -> bool {
        false
    }

    pub fn field(_name: &str) -> Option<u64> {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn measures_each_row_and_reports_progress() {
        let mut calls = Vec::new();
        let report = fingerprint_bench(&[(1, 1), (1, 2)], 3, |done, total| {
            calls.push((done, total))
        })
        .unwrap();
        assert_eq!(report.rows.len(), 2);
        assert_eq!((report.rows[1].mem_mib, report.rows[1].iterations), (1, 2));
        assert!(
            report
                .rows
                .iter()
                .all(|row| row.min_ms <= row.median_ms && row.median_ms <= row.max_ms)
        );
        assert_eq!(calls, (1..=6).map(|done| (done, 6)).collect::<Vec<_>>());
        assert!(report.sha256_64k_us > 0.0);
        let text = report.to_text();
        assert!(text.contains("| 1 | 2 |"), "{text}");
        assert!(text.contains("SHA-256 64 КіБ"), "{text}");
    }

    #[test]
    fn the_table_is_the_research_table() {
        assert_eq!(TABLE.len(), 10);
        assert!(TABLE.contains(&(64, 3)));
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    #[test]
    fn memory_is_read_on_linux() {
        assert!(memory::field("VmRSS:").is_some_and(|kib| kib > 0));
    }
}
