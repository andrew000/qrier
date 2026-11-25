//! «Діагностика → Виміряти відбиток» (`docs/research/crypto-v2.md`, розділ 3.2): вимір Argon2id відбитка на
//! телефоні без профілю. Таблиця — `qrier_core::bench::TABLE`, 5 повторів на рядок.

/// Поступ виміру: зроблено `done` повторів із `total`.
#[uniffi::export(with_foreign)]
pub trait BenchProgress: Send + Sync {
    /// Кличеться з блокувального потоку після кожного повтору; реалізація не блокує.
    fn on_progress(&self, done: u32, total: u32);
}

/// Один рядок виміру.
#[derive(Clone, Debug, PartialEq, uniffi::Record)]
pub struct BenchRow {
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
    /// Пік пам'яті процесу під час рядка, КіБ (`VmHWM`), якщо відомий.
    pub peak_kib: Option<u64>,
}

/// Результат виміру.
#[derive(Clone, Debug, PartialEq, uniffi::Record)]
pub struct FingerprintBench {
    /// Рядки таблиці.
    pub rows: Vec<BenchRow>,
    /// SHA-256 на 64 КіБ, мкс (медіана).
    pub sha256_us: f64,
    /// Той самий результат таблицею Markdown — для файла діагностики.
    pub text: String,
}

impl From<qrier_core::bench::Report> for FingerprintBench {
    fn from(report: qrier_core::bench::Report) -> Self {
        Self {
            rows: report
                .rows
                .iter()
                .map(|row| BenchRow {
                    mem_mib: row.mem_mib,
                    iterations: row.iterations,
                    median_ms: row.median_ms,
                    min_ms: row.min_ms,
                    max_ms: row.max_ms,
                    peak_kib: row.peak_kib,
                })
                .collect(),
            sha256_us: report.sha256_64k_us,
            text: report.to_text(),
        }
    }
}
