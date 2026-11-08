//! Файли результатів: заголовок із зерном і commit, детерміновані CSV і окремо виміряний час.

use std::fmt::Write as _;

use crate::engine::{MeetingRecord, Message, Outcomes, Timing};
use crate::trace::Trace;

/// Що записується в заголовок кожного файла.
#[derive(Clone, Debug)]
pub struct Header {
    /// Назва сценарію.
    pub scenario: String,
    /// Зерно.
    pub seed: u64,
    /// Commit коду.
    pub commit: String,
    /// Версія компілятора.
    pub rustc: String,
    /// BLAKE3 тексту сценарію.
    pub scenario_hash: String,
    /// BLAKE3 сліду контактів.
    pub trace_hash: String,
}

impl Header {
    fn line(&self) -> String {
        format!(
            "# scenario={} seed={} commit={} rustc={} scenario_blake3={} trace_blake3={}\n",
            self.scenario, self.seed, self.commit, self.rustc, self.scenario_hash, self.trace_hash
        )
    }
}

/// Шістнадцятковий запис.
#[must_use]
pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().fold(String::new(), |mut out, byte| {
        let _ = write!(out, "{byte:02x}");
        out
    })
}

fn opt<T: ToString>(value: Option<T>) -> String {
    value.map_or_else(String::new, |value| value.to_string())
}

/// Повідомлення: одне на рядок.
#[must_use]
pub fn messages_csv(header: &Header, messages: &[Message]) -> String {
    let mut out = header.line();
    out.push_str("id,kind,src,dst,created_s,body_len,full_identity,sent,delivered_s,couriers,direct_contact\n");
    for m in messages {
        let _ = writeln!(
            out,
            "{},{},{},{},{},{},{},{},{},{},{}",
            m.id,
            m.kind.name(),
            m.src,
            m.dst,
            m.created,
            m.body_len,
            u8::from(m.full_identity),
            u8::from(m.bundle_id.is_some()),
            opt(m.delivered),
            opt(m.couriers),
            u8::from(m.direct_contact),
        );
    }
    out
}

/// Зустрічі: детерміновані поля без часу машини.
#[must_use]
pub fn meetings_csv(header: &Header, meetings: &[MeetingRecord]) -> String {
    let mut out = header.line();
    out.push_str("start_s,a,b,budget,bytes_ab,bytes_ba,cut,outcome_a,outcome_b,delivered,transfer_bytes,steps\n");
    for m in meetings {
        let _ = writeln!(
            out,
            "{},{},{},{},{},{},{},{},{},{},{},{},{}",
            m.start,
            m.a,
            m.b,
            m.budget,
            m.bytes_ab,
            m.bytes_ba,
            u8::from(m.cut),
            opt(m.outcome_a.map(|o| format!("{o:?}"))),
            opt(m.outcome_b.map(|o| format!("{o:?}"))),
            m.delivered,
            m.transfer_bytes,
            m.steps,
            m.link_ms,
        );
    }
    out
}

/// Виміряний час зустрічей: залежить від машини, тому окремо від детермінованих файлів.
#[must_use]
pub fn timings_csv(header: &Header, timings: &[Timing]) -> String {
    let mut out = header.line();
    out.push_str("start_s,a,b,meeting_us,transfers,journal_us\n");
    for t in timings {
        let _ = writeln!(
            out,
            "{},{},{},{},{},{}",
            t.start,
            t.a,
            t.b,
            t.meeting_us,
            u8::from(t.transfers),
            t.journal_us
        );
    }
    out
}

/// Перцентиль із найближчим рангом: `p` від 0 до 100.
#[must_use]
pub fn percentile(sorted: &[u64], p: u64) -> Option<u64> {
    if sorted.is_empty() {
        return None;
    }
    let n = sorted.len() as u64;
    // Найближчий ранг: ceil(p/100 · n), щонайменше 1.
    let rank = (p * n).div_ceil(100).max(1);
    sorted
        .get(usize::try_from(rank - 1).unwrap_or(usize::MAX))
        .copied()
}

/// Розподіл часу: кількість, медіана, p95, максимум, мікросекунди.
#[must_use]
pub fn spread(values: impl Iterator<Item = u64>) -> (usize, Option<u64>, Option<u64>, Option<u64>) {
    let mut sorted: Vec<u64> = values.collect();
    sorted.sort_unstable();
    (
        sorted.len(),
        percentile(&sorted, 50),
        percentile(&sorted, 95),
        sorted.last().copied(),
    )
}

fn ms(value: Option<u64>) -> String {
    // Мікросекунди до мілісекунд із трьома знаками: ділення без втрат.
    value.map_or_else(
        || "—".to_owned(),
        |us| format!("{}.{:03}", us / 1_000, us % 1_000),
    )
}

/// Відбір зустрічей для рядка таблиці.
type Filter = fn(&Timing) -> bool;

/// Підсумок зерна людською мовою: те, що друкується і йде в `summary-<зерно>.txt`.
#[must_use]
pub fn summary(header: &Header, trace: &Trace, outcomes: &Outcomes) -> String {
    let mut out = header.line();
    let c = &outcomes.counters;
    let _ = writeln!(out, "контактів у сліді: {}", trace.contacts.len());
    let _ = writeln!(
        out,
        "спроб зустрічі: {}; відбулося: {}; пропущено через зайнятість: {}; бан: {}",
        c.attempts,
        outcomes.meetings.len(),
        c.skipped_busy,
        c.banned
    );
    let _ = writeln!(
        out,
        "профілі: {} мс на всі вузли",
        ms(Some(outcomes.provision_us))
    );
    let rows: [(&str, Filter); 3] = [
        ("усі зустрічі", |_| true),
        ("без передачі bundle", |t| !t.transfers),
        ("з передачею bundle", |t| t.transfers),
    ];
    let _ = writeln!(
        out,
        "час зустрічі, мс: вид | кількість | медіана | p95 | max"
    );
    for (name, keep) in &rows {
        let (n, p50, p95, max) = spread(
            outcomes
                .timings
                .iter()
                .filter(|t| keep(t))
                .map(|t| t.meeting_us),
        );
        let _ = writeln!(
            out,
            "  {name} | {n} | {} | {} | {}",
            ms(p50),
            ms(p95),
            ms(max)
        );
    }
    let (n, p50, p95, max) = spread(outcomes.timings.iter().map(|t| t.journal_us));
    let _ = writeln!(
        out,
        "журнал після зустрічі, мс: {n} | {} | {} | {}",
        ms(p50),
        ms(p95),
        ms(max)
    );
    let total_us: u64 = outcomes.timings.iter().map(|t| t.meeting_us).sum();
    let journal_us: u64 = outcomes.timings.iter().map(|t| t.journal_us).sum();
    let count = (outcomes.timings.len() as u64).max(1);
    let _ = writeln!(
        out,
        "сума часу зустрічей: {} мс, середнє {} мс; сума журналу: {} мс, середнє {} мс",
        ms(Some(total_us)),
        ms(Some(total_us / count)),
        ms(Some(journal_us)),
        ms(Some(journal_us / count))
    );
    let sent = outcomes
        .messages
        .iter()
        .filter(|m| m.bundle_id.is_some())
        .count();
    let delivered = outcomes
        .messages
        .iter()
        .filter(|m| m.delivered.is_some())
        .count();
    let _ = writeln!(
        out,
        "повідомлень: {}; надіслано: {sent}; доставлено: {delivered}; збоїв надсилання: {}",
        outcomes.messages.len(),
        c.send_failures
    );
    let cut = outcomes.meetings.iter().filter(|m| m.cut).count();
    let _ = writeln!(out, "зустрічей, обірваних бюджетом: {cut}");
    let _ = writeln!(
        out,
        "перевірки: V2 зустрічей, що створили копії, {}; V6 інваріантів {}; V7 байтів понад бюджет {}",
        c.copy_violations, c.invariant_failures, c.budget_violations
    );
    let _ = writeln!(
        out,
        "створено ACK під час зустрічей: {}; копії за збігом тега без витрати: адресату {}, хибний збіг фільтра {}; копії в обох після обриву: {}",
        c.acks_created, c.tag_copies_to_addressee, c.tag_copies_false_match, c.copies_after_cut
    );
    out
}
