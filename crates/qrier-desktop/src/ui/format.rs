//! Чисті функції відображення: розмір, час, відбиток, назва контакта, порядок статусів (ADR-0079).

use crate::dto::{Contact, SentStatus};
use crate::strings;

/// Ранг статусу: новий статус із події не повертає старіший (ADR-0079).
const fn rank(status: SentStatus) -> u8 {
    match status {
        SentStatus::Queued => 0,
        SentStatus::WithCouriers => 1,
        SentStatus::Expired => 2,
        SentStatus::Delivered => 3,
    }
}

/// Пізніший із двох статусів.
#[must_use]
pub const fn later_status(current: SentStatus, next: SentStatus) -> SentStatus {
    if rank(next) > rank(current) {
        next
    } else {
        current
    }
}

/// Розмір у двійкових одиницях: ціле для байтів і від 10 одиниць, інакше один знак після коми.
#[must_use]
pub fn bytes(value: u64) -> String {
    let mut unit = 0;
    // Десяті частки одиниці: точно для будь-якого u64, без f64.
    let mut tenths = u128::from(value) * 10;
    while tenths >= 10 * 1024 && unit < strings::UNITS.len() - 1 {
        tenths = (tenths * 10 / 1024 + 5) / 10;
        unit += 1;
    }
    let name = strings::UNITS[unit];
    if unit == 0 || tenths >= 100 {
        format!("{} {name}", (tenths + 5) / 10)
    } else if tenths % 10 == 0 {
        format!("{} {name}", tenths / 10)
    } else {
        format!("{},{} {name}", tenths / 10, tenths % 10)
    }
}

/// Дата за днями від 1970-01-01 (алгоритм `civil_from_days`, Hinnant, [Ref 87] у `docs/references.md`).
const fn civil(days: i64) -> (i64, i64, i64) {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + if month <= 2 { 1 } else { 0 };
    (year, month, day)
}

/// Секунди Unix у місцевому часі зі зсувом `offset` секунд від UTC; від'ємні межі не потрібні, бо час
/// повідомлень — після 1970 року.
fn local_seconds(unix: u64, offset: i32) -> i64 {
    i64::try_from(unix).unwrap_or(i64::MAX / 2) + i64::from(offset)
}

/// Час Unix як `ДД.ММ.РРРР ГГ:ХХ` за зсувом `offset` секунд від UTC.
#[must_use]
pub fn time_at(unix: u64, offset: i32) -> String {
    let local = local_seconds(unix, offset);
    let (year, month, day) = civil(local.div_euclid(86_400));
    let seconds = local.rem_euclid(86_400);
    format!(
        "{day:02}.{month:02}.{year} {:02}:{:02}",
        seconds / 3600,
        seconds % 3600 / 60
    )
}

/// Час без дати, якщо `unix` того самого місцевого дня, що й `now`, інакше повний. Зсуви — свої для кожного
/// моменту: між ними міг змінитися літній час.
#[must_use]
pub fn short_time_at(unix: u64, unix_offset: i32, now: u64, now_offset: i32) -> String {
    let local = local_seconds(unix, unix_offset);
    if local.div_euclid(86_400) == local_seconds(now, now_offset).div_euclid(86_400) {
        let seconds = local.rem_euclid(86_400);
        format!("{:02}:{:02}", seconds / 3600, seconds % 3600 / 60)
    } else {
        time_at(unix, unix_offset)
    }
}

/// Зсув місцевого часу від UTC у момент `unix`, секунд: часовий пояс ОС (`jiff`; рішення власника
/// 2026-11-11 і 2026-11-17, ADR-0084). Якщо пояс не визначено, — UTC.
#[must_use]
pub fn local_offset(unix: u64) -> i32 {
    i64::try_from(unix)
        .ok()
        .and_then(|secs| jiff::Timestamp::from_second(secs).ok())
        .map_or(0, |moment| {
            jiff::tz::TimeZone::system().to_offset(moment).seconds()
        })
}

/// Час Unix за місцевим часом машини.
#[must_use]
pub fn time(unix: u64) -> String {
    time_at(unix, local_offset(unix))
}

/// Час для бульбашки за місцевим часом: сьогоднішнє — лише `ГГ:ХХ`.
#[must_use]
pub fn short_time(unix: u64, now: u64) -> String {
    short_time_at(unix, local_offset(unix), now, local_offset(now))
}

/// Відбиток: дванадцять слів, по чотири в рядку для читання вголос (сітка 4 × 3, макети `08`, `21`).
#[must_use]
pub fn fingerprint_lines(words: &[String]) -> [String; 3] {
    let mut lines: [String; 3] = Default::default();
    for (line, chunk) in lines.iter_mut().zip(words.chunks(4)) {
        *line = chunk.join(" ");
    }
    lines
}

/// Назва контакта: мітка, а без неї — перші два слова відбитка (відповідь власника 4).
#[must_use]
pub fn contact_name(contact: &Contact) -> String {
    contact
        .label
        .clone()
        .unwrap_or_else(|| fingerprint_name(&contact.fingerprint))
}

/// Перші два слова відбитка: назва вузла без мітки, зокрема запиту від незнайомого. Без відбитка (запит,
/// якого ще не відкривали, ADR-0075) — «Невідомий відправник».
#[must_use]
pub fn fingerprint_name(words: &[String]) -> String {
    if words.is_empty() {
        return crate::strings::REQUEST_UNKNOWN.to_owned();
    }
    words.iter().take(2).cloned().collect::<Vec<_>>().join(" ")
}

/// Ініціали для кружка контакта: перші літери двох перших слів назви, великими.
#[must_use]
pub fn initials(name: &str) -> String {
    name.split_whitespace()
        .take(2)
        .filter_map(|word| word.chars().next())
        .flat_map(char::to_uppercase)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn statuses_never_go_back() {
        use SentStatus::{Delivered, Expired, Queued, WithCouriers};
        assert_eq!(later_status(Queued, WithCouriers), WithCouriers);
        assert_eq!(later_status(WithCouriers, Queued), WithCouriers);
        assert_eq!(later_status(WithCouriers, Expired), Expired);
        assert_eq!(
            later_status(Expired, Delivered),
            Delivered,
            "ACK після строку"
        );
        assert_eq!(later_status(Delivered, Expired), Delivered);
        assert_eq!(later_status(Delivered, WithCouriers), Delivered);
        assert_eq!(later_status(Queued, Queued), Queued);
    }

    #[test]
    fn sizes_use_binary_units() {
        assert_eq!(bytes(0), "0 Б");
        assert_eq!(bytes(1023), "1023 Б");
        assert_eq!(bytes(1024), "1 КіБ");
        assert_eq!(bytes(1536), "1,5 КіБ");
        assert_eq!(bytes(10 * 1024), "10 КіБ");
        assert_eq!(bytes(256 * 1024 * 1024), "256 МіБ");
        assert_eq!(bytes(2 * 2048 * 1024 * 1024), "4 ГіБ");
        assert_eq!(bytes(5 * 1024 * 1024 * 1024 * 1024), "5120 ГіБ");
        assert_eq!(bytes(u64::MAX), "17179869184 ГіБ");
    }

    #[test]
    fn times_follow_the_local_offset() {
        assert_eq!(time_at(0, 0), "01.01.1970 00:00");
        assert_eq!(
            time_at(951_782_400, 0),
            "29.02.2000 00:00",
            "високосний рік"
        );
        assert_eq!(time_at(1_794_389_580, 0), "11.11.2026 09:33");
        assert_eq!(time_at(4_133_980_740, 0), "31.12.2100 23:59");
        // Київ узимку UTC+2: та сама мить — 11:33.
        assert_eq!(time_at(1_794_389_580, 7200), "11.11.2026 11:33");
        // Зсув переносить через північ і через рік.
        assert_eq!(time_at(4_133_980_740, 3600), "01.01.2101 00:59");
        assert_eq!(time_at(0, -3600), "31.12.1969 23:00");
        assert_eq!(short_time_at(1_794_389_580, 0, 1_794_400_000, 0), "09:33");
        assert_eq!(
            short_time_at(1_794_389_580, 0, 1_794_478_400, 0),
            "11.11.2026 09:33"
        );
        // 23:30 UTC 11.11 — це вже 12.11 у Києві, як і «зараз» 08:00 UTC 12.11: той самий місцевий день.
        let late = 1_794_355_200 + 23 * 3600 + 1800;
        let next_morning = 1_794_355_200 + 86_400 + 8 * 3600;
        assert_eq!(short_time_at(late, 7200, next_morning, 7200), "01:30");
        assert_eq!(
            short_time_at(late, 0, next_morning, 0),
            "11.11.2026 23:30",
            "за UTC це вчора"
        );
        // Зсув самого моменту береться окремо від зсуву «зараз» (перехід на літній час між ними).
        assert_eq!(short_time_at(late, 7200, next_morning, 10_800), "01:30");
    }

    #[test]
    fn names_fall_back_to_two_fingerprint_words() {
        let mut contact = Contact {
            node_id: String::new(),
            label: None,
            fingerprint: [
                "ясен", "ліс", "дим", "сад", "ріка", "мед", "сіль", "дуб", "лан", "вир", "гай",
                "степ",
            ]
            .map(str::to_owned)
            .to_vec(),
            verified: false,
            mutual: false,
            heard: false,
        };
        assert_eq!(contact_name(&contact), "ясен ліс");
        assert_eq!(initials(&contact_name(&contact)), "ЯЛ");
        contact.label = Some("Боб".to_owned());
        assert_eq!(contact_name(&contact), "Боб");
        assert_eq!(initials("Боб"), "Б");
        assert_eq!(initials(""), "");
        assert_eq!(
            fingerprint_lines(&contact.fingerprint),
            [
                "ясен ліс дим сад".to_owned(),
                "ріка мед сіль дуб".to_owned(),
                "лан вир гай степ".to_owned()
            ]
        );
        assert_eq!(
            fingerprint_lines(&[]),
            [String::new(), String::new(), String::new()]
        );
        contact.label = None;
        contact.fingerprint.clear();
        assert_eq!(contact_name(&contact), "Невідомий відправник");
    }
}
