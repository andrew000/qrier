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

/// Час Unix як `ДД.ММ.РРРР ГГ:ХХ UTC`. Місцевий часовий пояс стандартна бібліотека не дає, а нова
/// залежність — окремий REQUEST; тому час явно позначено як UTC (ADR-0084).
#[must_use]
pub fn time(unix: u64) -> String {
    let days = i64::try_from(unix / 86_400).unwrap_or(i64::MAX / 2);
    let (year, month, day) = civil(days);
    let seconds = unix % 86_400;
    format!(
        "{day:02}.{month:02}.{year} {:02}:{:02} UTC",
        seconds / 3600,
        seconds % 3600 / 60
    )
}

/// Час без дати для бульбашки, якщо повідомлення сьогоднішнє (за UTC), інакше повний.
#[must_use]
pub fn short_time(unix: u64, now: u64) -> String {
    if unix / 86_400 == now / 86_400 {
        let seconds = unix % 86_400;
        format!("{:02}:{:02}", seconds / 3600, seconds % 3600 / 60)
    } else {
        time(unix)
    }
}

/// Відбиток: шість слів, по три в рядку для читання вголос.
#[must_use]
pub fn fingerprint_lines(words: &[String]) -> [String; 2] {
    let half = words.len().min(3);
    [words[..half].join(" "), words[half..].join(" ")]
}

/// Назва контакта: мітка, а без неї — перші два слова відбитка (відповідь власника 4).
#[must_use]
pub fn contact_name(contact: &Contact) -> String {
    contact.label.clone().unwrap_or_else(|| {
        contact
            .fingerprint
            .iter()
            .take(2)
            .cloned()
            .collect::<Vec<_>>()
            .join(" ")
    })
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
    fn times_are_utc_calendar_dates() {
        assert_eq!(time(0), "01.01.1970 00:00 UTC");
        assert_eq!(time(951_782_400), "29.02.2000 00:00 UTC", "високосний рік");
        assert_eq!(time(1_794_389_580), "11.11.2026 09:33 UTC");
        assert_eq!(time(4_133_980_740), "31.12.2100 23:59 UTC");
        assert_eq!(short_time(1_794_389_580, 1_794_400_000), "09:33");
        assert_eq!(
            short_time(1_794_389_580, 1_794_478_400),
            "11.11.2026 09:33 UTC"
        );
    }

    #[test]
    fn names_fall_back_to_two_fingerprint_words() {
        let mut contact = Contact {
            node_id: String::new(),
            label: None,
            fingerprint: ["ясен", "ліс", "дим", "сад", "ріка", "мед"]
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
            ["ясен ліс дим".to_owned(), "сад ріка мед".to_owned()]
        );
        assert_eq!(fingerprint_lines(&[]), [String::new(), String::new()]);
    }
}
