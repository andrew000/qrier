//! Файли результатів: заголовок із зерном і commit, детерміновані CSV і окремо виміряний час.

use std::fmt::Write as _;

use crate::engine::{MeetingRecord, Message, Outcomes, Snapshot, Timing};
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
    /// тегований SHA-256 тексту сценарію.
    pub scenario_hash: String,
    /// тегований SHA-256 сліду контактів.
    pub trace_hash: String,
}

impl Header {
    fn line(&self) -> String {
        format!(
            "# scenario={} seed={} commit={} rustc={} scenario_sha256={} trace_sha256={}\n",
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
    out.push_str("id,kind,src,dst,created_s,body_len,full_identity,sent,delivered_s,couriers,direct_contact,pair_met_ever,holders\n");
    for m in messages {
        let _ = writeln!(
            out,
            "{},{},{},{},{},{},{},{},{},{},{},{},{}",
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
            u8::from(m.pair_met_ever),
            opt(m.holders),
        );
    }
    out
}

/// Зустрічі: детерміновані поля без часу машини.
#[must_use]
pub fn meetings_csv(header: &Header, meetings: &[MeetingRecord]) -> String {
    let mut out = header.line();
    out.push_str("start_s,a,b,budget,bytes_ab,bytes_ba,cut,outcome_a,outcome_b,delivered,transfer_bytes,steps,link_ms,k16_started,k16_received,k16_declined\n");
    for m in meetings {
        let _ = writeln!(
            out,
            "{},{},{},{},{},{},{},{},{},{},{},{},{},{},{},{}",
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
            m.k16[0],
            m.k16[1],
            m.k16[2],
        );
    }
    out
}

/// Виміряний час зустрічей: залежить від машини, тому окремо від детермінованих файлів.
#[must_use]
pub fn timings_csv(header: &Header, timings: &[Timing]) -> String {
    let mut out = header.line();
    out.push_str(
        "start_s,a,b,meeting_us,transfers,journal_us,bundles_a,bundles_b,acked_a,acked_b\n",
    );
    for t in timings {
        let _ = writeln!(
            out,
            "{},{},{},{},{},{},{},{},{},{}",
            t.start,
            t.a,
            t.b,
            t.meeting_us,
            u8::from(t.transfers),
            t.journal_us,
            t.bundles[0],
            t.bundles[1],
            t.acked[0],
            t.acked[1]
        );
    }
    out
}

/// Знімки за добами (S5, S8): виявлення могильників і спам у сховищах чесних вузлів. Детерміновані.
#[must_use]
pub fn snapshots_csv(header: &Header, snapshots: &[Snapshot]) -> String {
    let mut out = header.line();
    out.push_str(
        "at_s,graveyard_edges,graveyard_suspected,honest_edges,honest_suspected,spam_bundles,spam_bytes,foreign_bytes,\
         graveyard_handed,graveyard_confirmed,graveyard_expired,graveyard_settled_edges,\
         honest_handed,honest_confirmed,honest_expired,honest_settled_edges\n",
    );
    for s in snapshots {
        let _ = writeln!(
            out,
            "{},{},{},{},{},{},{},{},{},{},{},{},{},{},{},{}",
            s.at,
            s.graveyard_edges.0,
            s.graveyard_edges.1,
            s.honest_edges.0,
            s.honest_edges.1,
            s.spam.0,
            s.spam.1,
            s.foreign_bytes,
            s.graveyard_acks[0],
            s.graveyard_acks[1],
            s.graveyard_acks[2],
            s.graveyard_acks[3],
            s.honest_acks[0],
            s.honest_acks[1],
            s.honest_acks[2],
            s.honest_acks[3]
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
        "створено ACK під час зустрічей: {}; копії за збігом тега без витрати: адресату {}, хибний збіг фільтра {}; копії за правилом стратегії: {}; копії в обох після обриву: {}",
        c.acks_created,
        c.tag_copies_to_addressee,
        c.tag_copies_false_match,
        c.strategy_copies,
        c.copies_after_cut
    );
    let _ = writeln!(
        out,
        "копії критерію, що зникли без передачі й доставки (витіснення): {}; bundle, що перевищували L: {}, найбільше перевищення {}",
        c.criterion_copies_dropped, c.over_l.0, c.over_l.1
    );
    if c.buried.0 > 0 || c.spam_meetings > 0 || c.crashes > 0 {
        let _ = writeln!(
            out,
            "S8 поховано чужих direct: {}, з них критерію {}; S5 зустрічей спамера: {}, створено спаму: {}, проковтнуто чесних direct: {}, з них критерію {}; S9 падінь: {}, з них після запису: {}, V6 після перезапуску: {}, пропущено зустрічей через падіння: {}, копії через падіння: {}",
            c.buried.0,
            c.buried.1,
            c.spam_meetings,
            c.spam_created,
            c.swallowed.0,
            c.swallowed.1,
            c.crashes,
            c.crashes_after_write,
            c.crash_invariant_failures,
            c.skipped_down,
            c.copies_after_crash
        );
    }
    if let Some(last) = outcomes.snapshots.last() {
        let _ = writeln!(
            out,
            "кінець прогону: ребер до могильників {}, підозрілих {}; чесних ребер {}, хибно підозрілих {}; спаму в чесних {} bundle, {} байтів; чужого в чесних {} байтів",
            last.graveyard_edges.0,
            last.graveyard_edges.1,
            last.honest_edges.0,
            last.honest_edges.1,
            last.spam.0,
            last.spam.1,
            last.foreign_bytes
        );
        let _ = writeln!(
            out,
            "ACK-статистика наприкінці (передано / підтверджено / прострочено / ребер із min_settled закритих): до могильників {} / {} / {} / {}; до чесних {} / {} / {} / {}",
            last.graveyard_acks[0],
            last.graveyard_acks[1],
            last.graveyard_acks[2],
            last.graveyard_acks[3],
            last.honest_acks[0],
            last.honest_acks[1],
            last.honest_acks[2],
            last.honest_acks[3]
        );
    }
    out
}

/// Показники критерію етапу 0 для одного зерна (`AGENTS.md` §1, уточнення власника 2026-11-07).
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Criterion {
    /// Надіслано повідомлень критерію.
    pub sent: usize,
    /// З них джерело й адресат не мали прямого контакту між створенням і доставкою або кінцем вікна:
    /// лише вони входять у метрику (відбір постфактум).
    pub eligible: usize,
    /// З відібраних доставлено в межах TTL.
    pub delivered: usize,
    /// Пари, що не зустрілися за весь прогін: скільки таких повідомлень і скільки доставлено.
    pub never_met: (usize, usize),
    /// Затримка доставлених відібраних, секунди: медіана і p95.
    pub latency_s: (Option<u64>, Option<u64>),
    /// Скільки доставлених відібраних пройшли через стільки кур'єрів.
    pub couriers: std::collections::BTreeMap<u32, usize>,
    /// Вузлів, що тримали копію, разом на всі доставлені відібрані.
    pub holders: u64,
    /// Передачі 16 KiB за прогін: розпочато, з квитанцією, з відмовою.
    pub k16: [u64; 3],
}

impl Criterion {
    /// Частка доставлених серед відібраних.
    #[must_use]
    pub fn ratio(&self) -> Option<f64> {
        // Кількості повідомлень точно подаються в f64.
        #[allow(clippy::cast_precision_loss)]
        (self.eligible > 0).then(|| self.delivered as f64 / self.eligible as f64)
    }

    /// Частка доставлених відібраних із щонайменше трьома кур'єрами.
    #[must_use]
    pub fn three_couriers_share(&self) -> Option<f64> {
        let three: usize = self.couriers.range(3..).map(|(_, n)| n).sum();
        #[allow(clippy::cast_precision_loss)]
        (self.delivered > 0).then(|| three as f64 / self.delivered as f64)
    }

    /// Обриви 16 KiB: розпочато, але ні квитанції, ні відмови.
    #[must_use]
    pub const fn k16_broken(&self) -> u64 {
        self.k16[0].saturating_sub(self.k16[1] + self.k16[2])
    }

    /// Один рядок тексту: так дочірній процес зерна передає критерій батьківському
    /// (`run.workers`). Зворотне перетворення — [`Criterion::from_line`].
    #[must_use]
    pub fn to_line(&self) -> String {
        let opt = |v: Option<u64>| v.map_or_else(|| "-".to_owned(), |v| v.to_string());
        let couriers: Vec<String> = self
            .couriers
            .iter()
            .map(|(k, n)| format!("{k}:{n}"))
            .collect();
        format!(
            "criterion sent={} eligible={} delivered={} never_met={}/{} latency_s={}/{} couriers={} holders={} k16={}/{}/{}",
            self.sent,
            self.eligible,
            self.delivered,
            self.never_met.0,
            self.never_met.1,
            opt(self.latency_s.0),
            opt(self.latency_s.1),
            couriers.join(","),
            self.holders,
            self.k16[0],
            self.k16[1],
            self.k16[2],
        )
    }

    /// Розбирає рядок [`Criterion::to_line`]. `None`, якщо рядок не такий.
    #[must_use]
    pub fn from_line(line: &str) -> Option<Self> {
        let mut fields = std::collections::BTreeMap::new();
        for field in line.strip_prefix("criterion ")?.split(' ') {
            let (key, value) = field.split_once('=')?;
            fields.insert(key, value);
        }
        let num = |text: &str| text.parse::<u64>().ok();
        let opt = |text: &str| {
            if text == "-" {
                Some(None)
            } else {
                num(text).map(Some)
            }
        };
        let pair = |key: &str| fields.get(key)?.split_once('/');
        let size = |text: &str| text.parse::<usize>().ok();
        let never_met = pair("never_met")?;
        let latency = pair("latency_s")?;
        let k16: Vec<u64> = fields
            .get("k16")?
            .split('/')
            .map(num)
            .collect::<Option<_>>()?;
        let mut couriers = std::collections::BTreeMap::new();
        for item in fields.get("couriers")?.split(',').filter(|s| !s.is_empty()) {
            let (k, n) = item.split_once(':')?;
            couriers.insert(k.parse().ok()?, size(n)?);
        }
        Some(Self {
            sent: size(fields.get("sent")?)?,
            eligible: size(fields.get("eligible")?)?,
            delivered: size(fields.get("delivered")?)?,
            never_met: (size(never_met.0)?, size(never_met.1)?),
            latency_s: (opt(latency.0)?, opt(latency.1)?),
            couriers,
            holders: num(fields.get("holders")?)?,
            k16: k16.try_into().ok()?,
        })
    }
}

/// Рахує критерій одного зерна. `ttl_s` — TTL direct: доставка пізніше не зараховується.
#[must_use]
pub fn criterion(messages: &[Message], meetings: &[MeetingRecord], ttl_s: u64) -> Criterion {
    let mut out = Criterion::default();
    let mut latencies = Vec::new();
    for m in messages
        .iter()
        .filter(|m| m.kind == crate::engine::MessageKind::Criterion && m.bundle_id.is_some())
    {
        out.sent += 1;
        let in_time = m.delivered.filter(|at| at - m.created <= ttl_s);
        if !m.pair_met_ever {
            out.never_met.0 += 1;
            out.never_met.1 += usize::from(in_time.is_some());
        }
        if m.direct_contact {
            continue;
        }
        out.eligible += 1;
        if let Some(at) = in_time {
            out.delivered += 1;
            latencies.push(at - m.created);
            *out.couriers.entry(m.couriers.unwrap_or(0)).or_default() += 1;
            out.holders += u64::from(m.holders.unwrap_or(0));
        }
    }
    latencies.sort_unstable();
    out.latency_s = (percentile(&latencies, 50), percentile(&latencies, 95));
    for meeting in meetings {
        for (total, value) in out.k16.iter_mut().zip(meeting.k16) {
            *total += u64::from(value);
        }
    }
    out
}

fn percent(value: Option<f64>) -> String {
    value.map_or_else(|| "—".to_owned(), |v| format!("{:.1}", v * 100.0))
}

fn hours(seconds: Option<u64>) -> String {
    // Секунди прогону точно подаються в f64.
    #[allow(clippy::cast_precision_loss)]
    seconds.map_or_else(|| "—".to_owned(), |s| format!("{:.1}", s as f64 / 3_600.0))
}

/// Межа відбору: менше повідомлень на зерно — зменшувати радіус (рішення власника).
pub const MIN_ELIGIBLE: usize = 50;
/// Поріг критерію: медіана за зернами.
pub const THRESHOLD: f64 = 0.90;

/// Таблиця критерію за зернами, медіана і висновок дослівно: «досягнуто» або «не досягнуто».
#[must_use]
pub fn criterion_table(rows: &[(u64, Criterion)]) -> String {
    let mut out = String::from(
        "| Зерно | Надіслано | Відібрано | Доставлено | Доставка, % | Пари без зустрічі: доставлено / усього | Затримка p50, год | p95, год | ≥ 3 кур'єрів, % | Копій на доставку | 16 KiB: розпочато / обірвано |\n| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |\n",
    );
    for (seed, c) in rows {
        // Кількості точно подаються в f64.
        #[allow(clippy::cast_precision_loss)]
        let copies = (c.delivered > 0).then(|| c.holders as f64 / c.delivered as f64);
        let _ = writeln!(
            out,
            "| {seed} | {} | {}{} | {} | {} | {} / {} | {} | {} | {} | {} | {} / {} |",
            c.sent,
            c.eligible,
            if c.eligible < MIN_ELIGIBLE {
                " (менше 50)"
            } else {
                ""
            },
            c.delivered,
            percent(c.ratio()),
            c.never_met.1,
            c.never_met.0,
            hours(c.latency_s.0),
            hours(c.latency_s.1),
            percent(c.three_couriers_share()),
            copies.map_or_else(|| "—".to_owned(), |v| format!("{v:.1}")),
            c.k16[0],
            c.k16_broken(),
        );
    }
    let mut ratios: Vec<f64> = rows.iter().filter_map(|(_, c)| c.ratio()).collect();
    ratios.sort_by(f64::total_cmp);
    let median = match ratios.len() {
        0 => None,
        n if n % 2 == 1 => Some(ratios[n / 2]),
        n => Some(f64::midpoint(ratios[n / 2 - 1], ratios[n / 2])),
    };
    let reached = median.is_some_and(|m| m >= THRESHOLD)
        && ratios.len() == rows.len()
        && rows.iter().all(|(_, c)| c.eligible >= MIN_ELIGIBLE);
    let _ = writeln!(
        out,
        "\nМедіана доставки за зернами: {} %. Поріг: 90 %.\n\nВисновок: {}.",
        percent(median),
        if reached {
            "досягнуто"
        } else {
            "не досягнуто"
        }
    );
    out
}
