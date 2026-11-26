//! `view`: що бачить користувач для кожного стану (ADR-0084). Дві панелі: ліворуч запити від незнайомих
//! (ADR-0085), контакти й рядок «вузли поруч», праворуч розмова бульбашками, запит або налаштування, картка,
//! вузли поруч. Логіки тут немає: лише
//! відображення [`Ui`] і повідомлення [`Message`] для `update`.

use core::fmt;

use iced::alignment::Horizontal;
use iced::widget::{
    Space, button, checkbox, column, container, mouse_area, pick_list, progress_bar, row,
    scrollable, text, text_input, tooltip,
};
use iced::{Alignment, Element, Font, Length, font};
use qrier_core::{ProfileSize, SlotKind};

use crate::dto;
use crate::strings;
use crate::ui::format;
use crate::ui::state::{
    AUTOLOCK_MINUTES, HoldTarget, Message, Pane, PinField, SIZES, ThemeChoice, Ui, size_mib,
};
use crate::ui::theme::{self, Colors};

/// Вбудований шрифт (Inter, OFL; `fonts/README.md`).
pub const INTER: Font = Font::with_name("Inter");
/// Напівжирний.
pub const INTER_SEMIBOLD: Font = Font {
    weight: font::Weight::Semibold,
    ..INTER
};
/// Ширина бічної панелі.
const SIDEBAR: f32 = 320.0;
/// Найбільша ширина бульбашки.
const BUBBLE: f32 = 520.0;
/// Ширина форм і карток праворуч.
const FORM: f32 = 560.0;

type El<'a> = Element<'a, Message>;

/// Вибір розміру профілю.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct SizeOption(ProfileSize);

impl fmt::Display for SizeOption {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&format::bytes(size_mib(self.0) * 1024 * 1024))
    }
}

/// Строк дії картки.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct DaysOption(u64);

impl fmt::Display for DaysOption {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&strings::days(self.0))
    }
}

/// Автоблокування.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct AutolockOption(u32);

impl fmt::Display for AutolockOption {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&strings::autolock(self.0))
    }
}

/// Вид додаткового PIN.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct KindOption(SlotKind);

impl fmt::Display for KindOption {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(if self.0 == SlotKind::Profile {
            strings::PIN_SECOND
        } else {
            strings::PIN_NUKE
        })
    }
}

/// Тема.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct ThemeOption(ThemeChoice);

impl fmt::Display for ThemeOption {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self.0 {
            ThemeChoice::Light => strings::THEME_LIGHT,
            ThemeChoice::Dark => strings::THEME_DARK,
        })
    }
}

fn hfill<'a>() -> El<'a> {
    Space::new().width(Length::Fill).into()
}

fn muted<'a>(content: impl text::IntoFragment<'a>, c: Colors) -> text::Text<'a> {
    text(content).size(13).color(c.muted)
}

fn title<'a>(content: impl text::IntoFragment<'a>) -> text::Text<'a> {
    text(content).size(17).font(INTER_SEMIBOLD)
}

fn error_line<'a>(error: Option<&'a String>, c: Colors) -> Option<El<'a>> {
    error.map(|error| text(error.as_str()).size(14).color(c.danger).into())
}

fn notice_line<'a>(notice: Option<&'a String>) -> Option<El<'a>> {
    notice.map(|notice| text(notice.as_str()).size(14).into())
}

fn card<'a>(content: impl Into<El<'a>>, c: Colors) -> El<'a> {
    container(content)
        .padding(16)
        .width(Length::Fill)
        .style(move |_| theme::card(c))
        .into()
}

fn warning<'a>(content: impl Into<El<'a>>, c: Colors) -> El<'a> {
    container(content)
        .padding(12)
        .width(Length::Fill)
        .style(move |_| theme::warning(c))
        .into()
}

/// Ідентифікатор поля PIN: за ним адаптер переводить фокус клавіатури.
#[must_use]
pub const fn field_id(field: PinField) -> &'static str {
    match field {
        PinField::CreatePin => "pin-create",
        PinField::CreateRepeat => "pin-create-repeat",
        PinField::Unlock => "pin-unlock",
        PinField::Normal => "pin-normal",
        PinField::New => "pin-new",
        PinField::Repeat => "pin-repeat",
        PinField::ChangeCurrent => "pin-change-current",
        PinField::ChangeNew => "pin-change-new",
        PinField::ChangeRepeat => "pin-change-repeat",
    }
}

fn pin_input<'a>(placeholder: &str, value: &str, field: PinField, busy: bool) -> El<'a> {
    let input = text_input(placeholder, value)
        .id(field_id(field))
        .secure(true)
        .padding(10);
    if busy {
        input.into()
    } else {
        input.on_input(move |pin| Message::Pin(field, pin)).into()
    }
}

fn labeled<'a>(label: impl text::IntoFragment<'a>, field: impl Into<El<'a>>, c: Colors) -> El<'a> {
    column![muted(label, c), field.into()].spacing(4).into()
}

fn fingerprint<'a>(words: &[String]) -> El<'a> {
    if words.is_empty() {
        return text(strings::FINGERPRINT_COMPUTING).size(15).into();
    }
    let [first, second, third] = format::fingerprint_lines(words);
    column![
        text(first).size(18).font(INTER_SEMIBOLD),
        text(second).size(18).font(INTER_SEMIBOLD),
        text(third).size(18).font(INTER_SEMIBOLD)
    ]
    .spacing(2)
    .into()
}

fn centered<'a>(content: impl Into<El<'a>>, width: f32, c: Colors) -> El<'a> {
    container(
        container(content)
            .padding(24)
            .width(Length::Fixed(width))
            .style(move |_| theme::card(c)),
    )
    .center(Length::Fill)
    .style(move |_| theme::fill(c.chat))
    .into()
}

/// Увесь інтерфейс.
#[must_use]
pub fn view(ui: &Ui) -> El<'_> {
    let c = theme::colors(ui.theme);
    match ui.info.as_ref().map(|info| info.phase) {
        None => centered(text(strings::LOADING), 320.0, c),
        Some(dto::Phase::NoProfile) => create(ui, c),
        Some(dto::Phase::Locked) => unlock(ui, c),
        Some(dto::Phase::Unlocked) => main(ui, c),
    }
}

fn create(ui: &Ui, c: Colors) -> El<'_> {
    let Some(info) = ui.info.as_ref() else {
        return Space::new().into();
    };
    let form = &ui.create;
    let needs_file = info.keystore == dto::Keystore::Unavailable;
    let keystore: El<'_> = match info.keystore {
        dto::Keystore::Dpapi => warning(text(strings::KEYSTORE_DPAPI).size(14), c),
        dto::Keystore::SecretService => warning(text(strings::KEYSTORE_SECRET_SERVICE).size(14), c),
        dto::Keystore::InsecureFile | dto::Keystore::Unavailable => {
            let mut consent = checkbox(form.consent)
                .label(strings::KEYSTORE_FILE_CONSENT)
                .size(16);
            if !form.busy {
                consent = consent.on_toggle(Message::CreateConsent);
            }
            warning(
                column![
                    text(strings::keystore_unavailable(info.keystore_note.as_deref())).size(14),
                    text(strings::KEYSTORE_FILE_RISK).size(14),
                    consent
                ]
                .spacing(8),
                c,
            )
        }
    };
    let both = format::bytes(2 * size_mib(form.size) * 1024 * 1024);
    let sizes: Vec<SizeOption> = SIZES.iter().copied().map(SizeOption).collect();
    let mut size = pick_list(sizes, Some(SizeOption(form.size)), |s: SizeOption| {
        Message::CreateSize(s.0)
    })
    .padding(8);
    if form.busy {
        size = pick_list(
            vec![SizeOption(form.size)],
            Some(SizeOption(form.size)),
            |s: SizeOption| Message::CreateSize(s.0),
        )
        .padding(8);
    }
    let progress: Option<El<'_>> = form.busy.then(|| match form.progress {
        Some((done, total)) => column![
            progress_bar(0.0..=1.0, ratio(done, total)).girth(6),
            muted(
                strings::create_progress(&format::bytes(done), &format::bytes(total)),
                c
            )
        ]
        .spacing(4)
        .into(),
        None => column![
            progress_bar(0.0..=1.0, 0.0).girth(6),
            muted(strings::CREATE_DERIVING, c)
        ]
        .spacing(4)
        .into(),
    });
    let submit = button(text(strings::CREATE_BUTTON))
        .padding([10, 18])
        .style(theme::primary(c))
        .on_press_maybe(
            (!form.busy && (!needs_file || form.consent)).then_some(Message::SubmitCreate),
        );
    centered(
        column![
            title(strings::CREATE_TITLE).size(22),
            labeled(
                strings::create_pin(info.min_pin_len),
                pin_input("", &form.pin, PinField::CreatePin, form.busy),
                c
            ),
            labeled(
                strings::CREATE_REPEAT,
                pin_input("", &form.repeat, PinField::CreateRepeat, form.busy),
                c
            ),
            labeled(strings::CREATE_SIZE, size, c),
            muted(strings::create_size_note(&both), c),
            keystore,
            progress,
            error_line(form.error.as_ref(), c),
            submit
        ]
        .spacing(14),
        520.0,
        c,
    )
}

fn ratio(done: u64, total: u64) -> f32 {
    if total == 0 {
        return 0.0;
    }
    // Точність f32 тут достатня: це лише довжина смуги.
    #[expect(clippy::cast_precision_loss, reason = "довжина смуги поступу")]
    let value = done as f32 / total as f32;
    value.min(1.0)
}

fn unlock(ui: &Ui, c: Colors) -> El<'_> {
    let Some(info) = ui.info.as_ref() else {
        return Space::new().into();
    };
    let form = &ui.unlock;
    let mut input = text_input("", &form.pin)
        .id(field_id(PinField::Unlock))
        .secure(true)
        .padding(10);
    if !form.busy {
        input = input
            .on_input(|pin| Message::Pin(PinField::Unlock, pin))
            .on_submit(Message::SubmitUnlock);
    }
    let label = if form.busy {
        strings::UNLOCK_BUSY
    } else {
        strings::UNLOCK_BUTTON
    };
    centered(
        column![
            title(strings::APP).size(26),
            labeled(strings::UNLOCK_PIN, input, c),
            error_line(form.error.as_ref(), c),
            button(text(label))
                .padding([10, 18])
                .width(Length::Fill)
                .style(theme::primary(c))
                .on_press_maybe((!form.busy).then_some(Message::SubmitUnlock)),
            muted(strings::unlock_min(info.min_pin_len), c)
        ]
        .spacing(14),
        380.0,
        c,
    )
}

fn main(ui: &Ui, c: Colors) -> El<'_> {
    let line =
        container(Space::new().width(1).height(Length::Fill)).style(move |_| theme::fill(c.line));
    row![
        sidebar(ui, c),
        line,
        container(right(ui, c))
            .width(Length::Fill)
            .height(Length::Fill)
            .style(move |_| theme::fill(c.chat))
    ]
    .into()
}

fn sidebar(ui: &Ui, c: Colors) -> El<'_> {
    let header = row![
        title(strings::APP).size(19),
        hfill(),
        button(text(strings::LOCK).size(14))
            .style(theme::flat(c))
            .on_press(Message::LockNow)
    ]
    .align_y(Alignment::Center)
    .padding([10, 14]);
    let mut items = column![];
    // Один рядок «Запити · N» над контактами — лише якщо запити є (ADR-0085). Сам перелік — праворуч, тож
    // контакти не зсуваються вниз, скільки б запитів не було.
    if !ui.main.requests.is_empty() {
        let open = matches!(ui.main.pane, Pane::Requests | Pane::Request);
        items = items.push(requests_row(ui.main.requests.len(), open, c));
    }
    if ui.main.contacts.is_empty() {
        items = items.push(container(muted(strings::NO_CONTACTS, c)).padding(16));
    } else {
        for contact in &ui.main.contacts {
            let selected =
                ui.main.pane == Pane::Chat && ui.main.selected.as_ref() == Some(&contact.node_id);
            items = items.push(contact_row(contact, selected, c));
        }
    }
    let list: El<'_> = scrollable(items).height(Length::Fill).into();
    let footer = column![
        button(text(strings::nearby_row(ui.main.nearby.peers.len())).size(14))
            .width(Length::Fill)
            .style(theme::flat(c))
            .on_press(Message::Open(Pane::Nearby)),
        row![
            button(text(strings::MY_CARD).size(14))
                .style(theme::flat(c))
                .on_press(Message::Open(Pane::Card)),
            hfill(),
            button(text(strings::SETTINGS).size(14))
                .style(theme::flat(c))
                .on_press(Message::Open(Pane::Settings))
        ]
    ]
    .spacing(2)
    .padding([8, 8]);
    container(column![
        header,
        container(list).height(Length::Fill),
        container(Space::new().height(1).width(Length::Fill)).style(move |_| theme::fill(c.line)),
        footer
    ])
    .width(SIDEBAR)
    .height(Length::Fill)
    .style(move |_| theme::fill(c.sidebar))
    .into()
}

fn avatar<'a>(name: &str, node: &str, size: f32) -> El<'a> {
    let color = theme::avatar_color(node);
    container(
        text(format::initials(name))
            .size(size * 0.38)
            .font(INTER_SEMIBOLD),
    )
    .center(size)
    .style(move |_| theme::avatar(color))
    .into()
}

/// Рядок «Запити · N» над контактами: відкриває перелік запитів праворуч.
fn requests_row<'a>(count: usize, open: bool, c: Colors) -> El<'a> {
    let counter = container(text(count.to_string()).size(12).color(c.on_accent))
        .padding([1, 8])
        .style(move |_| theme::pill(c.accent, c.on_accent));
    button(
        row![
            text(strings::REQUESTS).font(INTER_SEMIBOLD).size(15),
            text("·").size(15),
            counter
        ]
        .spacing(8)
        .align_y(Alignment::Center),
    )
    .padding([10, 14])
    .width(Length::Fill)
    .style(theme::contact_row(c, open))
    .on_press(Message::Open(Pane::Requests))
    .into()
}

/// Перелік запитів праворуч (ADR-0085).
fn requests_pane(ui: &Ui, c: Colors) -> El<'_> {
    let mut list = column![
        title(strings::REQUESTS_TITLE).size(20),
        muted(strings::REQUESTS_EXPLAIN, c)
    ]
    .spacing(8);
    for request in &ui.main.requests {
        list = list.push(request_row(request, false, c));
    }
    list.into()
}

fn request_row<'a>(request: &'a dto::Request, selected: bool, c: Colors) -> El<'a> {
    let name = format::fingerprint_name(&request.fingerprint);
    let secondary = if selected {
        iced::Color {
            a: 0.8,
            ..c.on_accent
        }
    } else {
        c.muted
    };
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    let line = strings::request_row(request.messages, &format::short_time(request.last_at, now));
    button(
        row![
            avatar(&name, &request.node_id, 42.0),
            column![
                text(name).font(INTER_SEMIBOLD).size(15),
                text(line).size(13).color(secondary)
            ]
            .spacing(2)
        ]
        .spacing(12)
        .align_y(Alignment::Center),
    )
    .padding([8, 12])
    .width(Length::Fill)
    .style(theme::contact_row(c, selected))
    .on_press(Message::SelectRequest(request.node_id.clone()))
    .into()
}

fn contact_row<'a>(contact: &'a dto::Contact, selected: bool, c: Colors) -> El<'a> {
    let name = format::contact_name(contact);
    let secondary = if selected {
        iced::Color {
            a: 0.8,
            ..c.on_accent
        }
    } else {
        c.muted
    };
    let words = contact
        .fingerprint
        .iter()
        .take(2)
        .cloned()
        .collect::<Vec<_>>()
        .join(" ");
    let mark = if contact.verified {
        strings::VERIFIED
    } else {
        strings::NOT_VERIFIED
    };
    let mark_color = if contact.verified && !selected {
        c.delivered
    } else {
        secondary
    };
    button(
        row![
            avatar(&name, &contact.node_id, 42.0),
            column![
                text(name).font(INTER_SEMIBOLD).size(15),
                row![
                    text(words).size(13).color(secondary),
                    text("·").size(13).color(secondary),
                    text(mark).size(13).color(mark_color)
                ]
                .spacing(6)
            ]
            .spacing(2)
        ]
        .spacing(12)
        .align_y(Alignment::Center),
    )
    .padding([8, 12])
    .width(Length::Fill)
    .style(theme::contact_row(c, selected))
    .on_press(Message::Select(contact.node_id.clone()))
    .into()
}

fn banners(ui: &Ui, c: Colors) -> El<'_> {
    let mut items = column![].spacing(6);
    if let Some(banner) = &ui.banner {
        items = items.push(warning(
            row![
                text(banner.as_str()).size(14).width(Length::Fill),
                button(text(strings::CLOSE).size(13))
                    .style(theme::flat(c))
                    .on_press(Message::DismissBanner)
            ]
            .align_y(Alignment::Center)
            .spacing(8),
            c,
        ));
    }
    if ui.firewall {
        let toggle = if ui.firewall_details {
            strings::FIREWALL_LESS
        } else {
            strings::FIREWALL_MORE
        };
        let mut hint = column![
            row![
                text(strings::FIREWALL).size(14).width(Length::Fill),
                button(text(toggle).size(13))
                    .style(theme::flat(c))
                    .on_press(Message::ToggleFirewallDetails),
                button(text(strings::CLOSE).size(13))
                    .style(theme::flat(c))
                    .on_press(Message::DismissFirewall)
            ]
            .align_y(Alignment::Center)
            .spacing(8)
        ]
        .spacing(6);
        if ui.firewall_details {
            for step in strings::FIREWALL_STEPS {
                hint = hint.push(row![text("•").size(14), text(step).size(14)].spacing(8));
            }
        }
        items = items.push(warning(hint, c));
    }
    items.into()
}

fn right(ui: &Ui, c: Colors) -> El<'_> {
    let body: El<'_> = match ui.main.pane {
        Pane::Chat => match ui.selected_contact() {
            Some(contact) => chat(ui, contact, c),
            None => container(muted(strings::PICK_CONTACT, c).size(15))
                .center(Length::Fill)
                .into(),
        },
        Pane::Requests => panel(requests_pane(ui, c)),
        Pane::Request => match ui.selected_request() {
            Some(request) => request_pane(ui, request, c),
            None => container(muted(strings::PICK_CONTACT, c).size(15))
                .center(Length::Fill)
                .into(),
        },
        Pane::Card => panel(card_pane(ui, c)),
        Pane::Settings => panel(settings(ui, c)),
        Pane::Responsibility => panel(responsibility(c)),
        Pane::Nearby => panel(nearby(ui, c)),
    };
    let has_banner = ui.banner.is_some() || ui.firewall;
    if has_banner {
        column![container(banners(ui, c)).padding([8, 12]), body].into()
    } else {
        body
    }
}

fn panel<'a>(content: impl Into<El<'a>>) -> El<'a> {
    scrollable(
        container(container(content).max_width(FORM))
            .padding(20)
            .width(Length::Fill)
            .align_x(Horizontal::Center),
    )
    .height(Length::Fill)
    .into()
}

fn chat<'a>(ui: &'a Ui, contact: &'a dto::Contact, c: Colors) -> El<'a> {
    let name = format::contact_name(contact);
    let mut actions = row![].spacing(4).align_y(Alignment::Center);
    if !contact.verified {
        actions = actions.push(
            button(text(strings::MARK_VERIFIED).size(13))
                .style(theme::flat(c))
                .on_press(Message::MarkVerified),
        );
    }
    actions = actions.push(
        button(text(strings::LABEL).size(13))
            .style(theme::flat(c))
            .on_press(Message::EditLabel),
    );
    actions = actions.push(
        button(text(strings::DELETE_CONTACT).size(13))
            .style(theme::flat(c))
            .on_press(Message::AskDeleteContact),
    );
    let status: El<'_> = if contact.verified {
        text(strings::VERIFIED).size(13).color(c.delivered).into()
    } else {
        muted(strings::HEADER_NOT_VERIFIED, c).into()
    };
    let mut header = column![
        row![
            avatar(&name, &contact.node_id, 38.0),
            column![
                text(name.clone()).font(INTER_SEMIBOLD).size(16),
                row![
                    muted(contact.fingerprint.join(" "), c),
                    status,
                    contact.mutual.then(|| muted(strings::MUTUAL, c)),
                    contact.heard.then(|| muted(strings::HEARD, c))
                ]
                .spacing(8)
            ]
            .spacing(2),
            hfill(),
            actions
        ]
        .spacing(12)
        .align_y(Alignment::Center)
    ];
    if let Some(label) = &ui.main.editing_label {
        let max = ui.info.as_ref().map_or(0, |info| info.max_label_chars);
        header = header.push(
            row![
                text_input(&strings::label_field(max), label)
                    .on_input(Message::LabelInput)
                    .on_submit(Message::SaveLabel)
                    .padding(8),
                button(text(strings::SAVE).size(13))
                    .style(theme::primary(c))
                    .on_press(Message::SaveLabel),
                button(text(strings::CANCEL).size(13))
                    .style(theme::flat(c))
                    .on_press(Message::CancelLabel)
            ]
            .spacing(8)
            .align_y(Alignment::Center),
        );
    }
    if ui.main.deleting {
        header = header.push(
            column![
                text(strings::DELETE_CONTACT_NOTE).size(14),
                row![
                    hold_button(strings::DELETE_CONTACT_HOLD, HoldTarget::DeleteContact, c),
                    button(text(strings::CANCEL).size(13))
                        .style(theme::flat(c))
                        .on_press(Message::CancelDeleteContact)
                ]
                .spacing(8)
                .align_y(Alignment::Center),
                progress_bar(0.0..=1.0, ui.hold_progress(HoldTarget::DeleteContact)).girth(6)
            ]
            .spacing(6),
        );
    }
    let header = container(header.spacing(8))
        .padding([10, 16])
        .width(Length::Fill)
        .style(move |_| theme::fill(c.sidebar));
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    let messages: El<'_> = if ui.main.history.is_empty() {
        container(muted(strings::NO_MESSAGES, c))
            .center(Length::Fill)
            .into()
    } else {
        scrollable(
            column(ui.main.history.iter().map(|entry| bubble(entry, now, c)))
                .spacing(6)
                .padding([12, 18]),
        )
        .anchor_bottom()
        .height(Length::Fill)
        .width(Length::Fill)
        .into()
    };
    let max = ui.max_text_bytes();
    let used = ui.main.draft.len();
    let counter_color = if used > max { c.danger } else { c.muted };
    let mut input = text_input(strings::MESSAGE_PLACEHOLDER, &ui.main.draft)
        .padding(10)
        .size(15)
        .style(theme::composer(c));
    if !ui.main.sending {
        input = input.on_input(Message::Draft).on_submit(Message::SendDraft);
    }
    let composer = container(
        column![
            row![
                input,
                text(strings::bytes_counter(used, max))
                    .size(12)
                    .color(counter_color),
                button(text(strings::SEND).size(14))
                    .padding([8, 14])
                    .style(theme::primary(c))
                    .on_press_maybe(ui.can_send().then_some(Message::SendDraft))
            ]
            .spacing(10)
            .align_y(Alignment::Center),
            error_line(ui.main.error.as_ref(), c)
        ]
        .spacing(4),
    )
    .padding([8, 14])
    .width(Length::Fill)
    .style(move |_| theme::fill(c.sidebar));
    column![header, messages, composer].into()
}

/// Запит від незнайомого (ADR-0085): відбиток, текст, пояснення, «Прийняти» і «Відхилити». Поля вводу немає:
/// відповісти можна лише після прийняття.
fn request_pane<'a>(ui: &'a Ui, request: &'a dto::Request, c: Colors) -> El<'a> {
    let name = format::fingerprint_name(&request.fingerprint);
    let header = container(
        column![
            row![
                avatar(&name, &request.node_id, 38.0),
                column![
                    text(strings::REQUEST_TITLE).font(INTER_SEMIBOLD).size(16),
                    muted(strings::messages_count(request.messages), c)
                ]
                .spacing(2),
                hfill(),
                button(text(strings::BACK_TO_REQUESTS).size(13))
                    .style(theme::flat(c))
                    .on_press(Message::Open(Pane::Requests))
            ]
            .spacing(12)
            .align_y(Alignment::Center),
            muted(strings::REQUEST_FINGERPRINT, c).size(13),
            fingerprint(&request.fingerprint),
            text(strings::REQUEST_EXPLAIN).size(14)
        ]
        .spacing(8),
    )
    .padding([12, 16])
    .width(Length::Fill)
    .style(move |_| theme::fill(c.sidebar));
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    let messages: El<'_> = if ui.main.history.is_empty() {
        container(muted(strings::NO_MESSAGES, c))
            .center(Length::Fill)
            .into()
    } else {
        scrollable(
            column(ui.main.history.iter().map(|entry| bubble(entry, now, c)))
                .spacing(6)
                .padding([12, 18]),
        )
        .anchor_bottom()
        .height(Length::Fill)
        .width(Length::Fill)
        .into()
    };
    let busy = ui.main.deciding;
    let actions: El<'_> = if ui.main.declining {
        warning(
            column![
                text(strings::DECLINE_CONFIRM).size(14),
                row![
                    hfill(),
                    button(text(strings::CANCEL).size(14))
                        .style(theme::flat(c))
                        .on_press_maybe((!busy).then_some(Message::CancelDecline)),
                    button(text(strings::DECLINE_FOREVER).size(14))
                        .padding([8, 14])
                        .style(theme::danger(c))
                        .on_press_maybe((!busy).then_some(Message::ConfirmDecline))
                ]
                .spacing(8)
                .align_y(Alignment::Center)
            ]
            .spacing(8),
            c,
        )
    } else {
        row![
            hfill(),
            button(text(strings::DECLINE).size(14))
                .padding([8, 14])
                .style(theme::danger(c))
                .on_press_maybe((!busy).then_some(Message::DeclineRequest)),
            button(text(strings::ACCEPT).size(14))
                .padding([8, 14])
                .style(theme::primary(c))
                .on_press_maybe((!busy).then_some(Message::AcceptRequest))
        ]
        .spacing(10)
        .align_y(Alignment::Center)
        .into()
    };
    let footer = container(column![actions, error_line(ui.main.error.as_ref(), c)].spacing(4))
        .padding([10, 14])
        .width(Length::Fill)
        .style(move |_| theme::fill(c.sidebar));
    column![header, messages, footer].into()
}

fn bubble<'a>(entry: &'a dto::HistoryEntry, now: u64, c: Colors) -> El<'a> {
    match entry {
        dto::HistoryEntry::Waiting { first, last } => container(
            container(muted(strings::waiting(*first, *last), c))
                .padding([4, 10])
                .style(move |_| theme::pill(c.sidebar, c.muted)),
        )
        .width(Length::Fill)
        .align_x(Horizontal::Center)
        .into(),
        dto::HistoryEntry::NoReply { .. } => {
            container(warning(text(strings::NO_REPLY_HINT).size(14), c))
                .width(Length::Fill)
                .align_x(Horizontal::Center)
                .into()
        }
        dto::HistoryEntry::Received {
            sent_at,
            text: body,
            ..
        } => {
            let meta = muted(strings::received_at(&format::short_time(*sent_at, now)), c).size(11);
            let content = container(column![text(body.as_str()).size(15), meta].spacing(2))
                .padding([8, 12])
                .max_width(BUBBLE)
                .style(move |_| theme::bubble(c.other, c.text));
            row![content, hfill()].into()
        }
        dto::HistoryEntry::Sent {
            sent_at,
            text: body,
            status,
            ..
        } => {
            let icon_color = if *status == dto::SentStatus::Delivered {
                c.delivered
            } else if *status == dto::SentStatus::Expired {
                c.danger
            } else {
                c.muted
            };
            let icon = tooltip(
                text(strings::status_icon(*status))
                    .size(13)
                    .color(icon_color),
                container(text(strings::status_hint(*status)).size(13))
                    .padding(8)
                    .max_width(320)
                    .style(move |_| theme::card(c)),
                tooltip::Position::Top,
            );
            let meta = row![
                muted(format::short_time(*sent_at, now), c).size(11),
                muted(strings::status_text(*status), c).size(11),
                icon
            ]
            .spacing(5)
            .align_y(Alignment::Center);
            let content = container(
                column![text(body.as_str()).size(15), meta]
                    .spacing(2)
                    .align_x(Horizontal::Right),
            )
            .padding([8, 12])
            .max_width(BUBBLE)
            .style(move |_| theme::bubble(c.own, c.text));
            row![hfill(), content].into()
        }
    }
}

fn card_pane(ui: &Ui, c: Colors) -> El<'_> {
    let main = &ui.main;
    let days: Vec<DaysOption> = crate::app::CARD_DAYS
        .iter()
        .copied()
        .map(DaysOption)
        .collect();
    let mine = card(
        column![
            title(strings::MY_FINGERPRINT),
            muted(strings::MY_FINGERPRINT_NOTE, c),
            fingerprint(&main.mine),
            row![
                muted(strings::CARD_DAYS, c),
                pick_list(days, Some(DaysOption(main.card_days)), |d: DaysOption| {
                    Message::CardDays(d.0)
                })
                .padding(6)
            ]
            .spacing(10)
            .align_y(Alignment::Center),
            warning(text(strings::CARD_ONE_PERSON).size(14), c),
            row![
                button(text(strings::EXPORT_CARD).size(14))
                    .padding([8, 14])
                    .style(theme::flat(c))
                    .on_press(Message::ExportCard),
                button(text(strings::IMPORT_CARD).size(14))
                    .padding([8, 14])
                    .style(theme::primary(c))
                    .on_press(Message::ImportCard)
            ]
            .spacing(10),
            notice_line(main.notice.as_ref()),
            error_line(main.error.as_ref(), c)
        ]
        .spacing(12),
        c,
    );
    let mut items = column![mine].spacing(14);
    if let Some(preview) = &main.preview {
        let max = ui.info.as_ref().map_or(0, |info| info.max_label_chars);
        let validity: El<'_> = if preview.card.expired {
            text(strings::card_expired(&format::time(
                preview.card.expires_at,
            )))
            .size(14)
            .color(c.danger)
            .into()
        } else {
            muted(
                strings::card_valid(&format::time(preview.card.expires_at)),
                c,
            )
            .into()
        };
        let known = preview
            .card
            .known
            .then(|| warning(text(strings::CARD_KNOWN).size(14), c));
        items = items.push(card(
            column![
                title(strings::NEW_CARD),
                known,
                validity,
                text(strings::CARD_COMPARE).size(14),
                fingerprint(&preview.card.fingerprint),
                labeled(
                    strings::label_field(max),
                    text_input("", &preview.label)
                        .on_input(Message::PreviewLabel)
                        .padding(8),
                    c
                ),
                checkbox(preview.verified)
                    .label(strings::CARD_VERIFIED)
                    .on_toggle(Message::PreviewVerified),
                checkbox(preview.mutual)
                    .label(strings::CARD_MUTUAL)
                    .on_toggle(Message::PreviewMutual),
                row![
                    button(text(strings::ADD))
                        .padding([8, 16])
                        .style(theme::primary(c))
                        .on_press_maybe(
                            (!preview.card.expired && preview.verified)
                                .then_some(Message::ConfirmAdd)
                        ),
                    button(text(strings::CANCEL))
                        .padding([8, 16])
                        .style(theme::flat(c))
                        .on_press(Message::CancelAdd)
                ]
                .spacing(10)
            ]
            .spacing(12),
            c,
        ));
    }
    items.into()
}

fn settings(ui: &Ui, c: Colors) -> El<'_> {
    let main = &ui.main;
    let min = ui.info.as_ref().map_or(0, |info| info.min_pin_len);
    let mut items = column![title(strings::SETTINGS).size(20)].spacing(14);

    if let Some(status) = &main.status {
        items = items.push(card(
            column![
                title(strings::PRESENCE),
                checkbox(status.passive)
                    .label(strings::PASSIVE)
                    .on_toggle(Message::SetPassive)
            ]
            .spacing(10),
            c,
        ));
    }
    let themes = vec![
        ThemeOption(ThemeChoice::Light),
        ThemeOption(ThemeChoice::Dark),
    ];
    items = items.push(card(
        row![
            title(strings::THEME),
            hfill(),
            pick_list(themes, Some(ThemeOption(ui.theme)), |t: ThemeOption| {
                Message::Theme(t.0)
            })
            .padding(6)
        ]
        .align_y(Alignment::Center),
        c,
    ));
    let autolock: Vec<AutolockOption> = AUTOLOCK_MINUTES
        .iter()
        .copied()
        .map(AutolockOption)
        .collect();
    items = items.push(card(
        column![
            title(strings::LOCKING),
            text(strings::LOCKING_NOTE).size(14),
            row![
                button(text(strings::LOCK_NOW).size(14))
                    .padding([8, 14])
                    .style(theme::primary(c))
                    .on_press(Message::LockNow),
                hfill(),
                muted(strings::AUTOLOCK, c),
                pick_list(
                    autolock,
                    Some(AutolockOption(ui.autolock)),
                    |a: AutolockOption| { Message::Autolock(a.0) }
                )
                .padding(6)
            ]
            .spacing(10)
            .align_y(Alignment::Center),
            muted(strings::AUTOLOCK_NOTE, c)
        ]
        .spacing(10),
        c,
    ));

    // Змінити PIN відкритого профілю (ADR-0101): ті самі тексти й поля в обох профілях.
    let busy = main.changing_pin || main.adding_pin;
    items = items.push(card(
        column![
            title(strings::CHANGE_PIN),
            text(strings::CHANGE_PIN_NOTE).size(14),
            labeled(
                strings::CURRENT_PIN,
                pin_input("", &main.change_current, PinField::ChangeCurrent, busy),
                c,
            ),
            labeled(
                strings::new_own_pin(min),
                pin_input("", &main.change_new, PinField::ChangeNew, busy),
                c,
            ),
            labeled(
                strings::NEW_PIN_REPEAT,
                pin_input("", &main.change_repeat, PinField::ChangeRepeat, busy),
                c,
            ),
            button(text(strings::CHANGE_PIN).size(14))
                .padding([8, 14])
                .style(theme::primary(c))
                .on_press_maybe((!busy).then_some(Message::SubmitChangePin)),
        ]
        .spacing(10),
        c,
    ));

    // Другий профіль і PIN стирання (ADR-0098): ті самі тексти й поля в обох профілях; вікно не знає й не
    // каже, чи є другий профіль чи PIN стирання.
    let kinds = vec![KindOption(SlotKind::Profile), KindOption(SlotKind::Nuke)];
    let second = main.pin_kind == SlotKind::Profile;
    let mut pin = column![
        title(strings::EXTRA_PIN),
        pick_list(kinds, Some(KindOption(main.pin_kind)), |k: KindOption| {
            Message::PinKind(k.0)
        })
        .padding(6)
    ]
    .spacing(10);
    if second {
        pin = pin
            .push(text(strings::SECOND_NOTE).size(14))
            .push(warning(text(strings::SECOND_WARNING).size(14), c));
    } else {
        pin = pin.push(text(strings::NUKE_PIN_NOTE).size(14));
    }
    pin = pin
        .push(labeled(
            strings::CURRENT_PIN,
            pin_input("", &main.normal_pin, PinField::Normal, main.adding_pin),
            c,
        ))
        .push(labeled(
            if second {
                strings::second_pin(min)
            } else {
                strings::nuke_pin(min)
            },
            pin_input("", &main.new_pin, PinField::New, main.adding_pin),
            c,
        ))
        .push(labeled(
            strings::NEW_PIN_REPEAT,
            pin_input("", &main.repeat_pin, PinField::Repeat, main.adding_pin),
            c,
        ));
    if second {
        pin = pin
            .push(hold_button(
                strings::REPLACE_SECOND_HOLD,
                HoldTarget::ReplaceSecond,
                c,
            ))
            .push(progress_bar(0.0..=1.0, ui.hold_progress(HoldTarget::ReplaceSecond)).girth(6));
    } else {
        pin = pin.push(
            button(text(strings::SET_NUKE).size(14))
                .padding([8, 14])
                .style(theme::primary(c))
                .on_press_maybe((!main.adding_pin).then_some(Message::SubmitAddPin)),
        );
    }
    pin = pin
        .push(notice_line(main.notice.as_ref()))
        .push(error_line(main.error.as_ref(), c))
        .push(
            button(text(strings::RESPONSIBILITY).size(14))
                .padding([6, 10])
                .style(button::text)
                .on_press(Message::Open(Pane::Responsibility)),
        );
    items = items.push(card(pin, c));

    if let Some(status) = &main.status {
        items = items.push(card(
            column![
                title(strings::STORAGE),
                text(strings::profile_size(&format::bytes(status.profile_bytes))).size(14),
                text(strings::filled(
                    &format::bytes(status.used_bytes),
                    &format::bytes(status.capacity_bytes),
                    status.percent
                ))
                .size(14),
                progress_bar(0.0..=1.0, ratio(status.used_bytes, status.capacity_bytes)).girth(6),
                text(strings::secrets(status.keystore)).size(14)
            ]
            .spacing(8),
            c,
        ));
    }

    items = items.push(card(
        column![
            title(strings::NUKE_TITLE),
            text(strings::NUKE_NOTE).size(14),
            hold_button(strings::NUKE_HOLD, HoldTarget::Wipe, c),
            progress_bar(0.0..=1.0, ui.hold_progress(HoldTarget::Wipe)).girth(6)
        ]
        .spacing(10),
        c,
    ));
    items.into()
}

/// Кнопка з утриманням 2 с: натискання й відпускання ловить `mouse_area` над «кнопкою»-контейнером.
fn hold_button<'a>(label: &'a str, target: HoldTarget, c: Colors) -> El<'a> {
    mouse_area(
        container(text(label).size(14).color(iced::Color::WHITE))
            .padding([10, 16])
            .style(move |_| theme::bubble(c.danger, iced::Color::WHITE)),
    )
    .on_press(Message::HoldPress(target))
    .on_release(Message::HoldRelease)
    .on_exit(Message::HoldRelease)
    .into()
}

/// Довідка «Відповідальність людини» (ADR-0098): однакова в обох профілях.
fn responsibility<'a>(c: Colors) -> El<'a> {
    let mut items = column![
        title(strings::RESPONSIBILITY).size(20),
        text(strings::RESPONSIBILITY_INTRO).size(14)
    ]
    .spacing(14);
    for (heading, body) in strings::RESPONSIBILITY_ITEMS {
        items = items.push(card(
            column![title(heading), text(body).size(14)].spacing(8),
            c,
        ));
    }
    items = items
        .push(title(strings::RESPONSIBILITY_SYSTEM).size(18))
        .push(text(strings::RESPONSIBILITY_SYSTEM_INTRO).size(14));
    for (heading, body) in strings::RESPONSIBILITY_SYSTEM_ITEMS {
        items = items.push(card(
            column![title(heading), text(body).size(14)].spacing(8),
            c,
        ));
    }
    items
        .push(
            button(text(strings::BACK_TO_SETTINGS).size(14))
                .padding([8, 14])
                .style(theme::primary(c))
                .on_press(Message::Open(Pane::Settings)),
        )
        .into()
}

fn nearby(ui: &Ui, c: Colors) -> El<'_> {
    let snapshot = &ui.main.nearby;
    let mut peers = column![].spacing(8);
    if snapshot.peers.is_empty() {
        peers = peers.push(text(strings::NEARBY_NONE).size(14));
    }
    for peer in &snapshot.peers {
        let transport = strings::transport(peer.transport_id);
        let since = format::time(peer.since);
        let mut entry = column![if peer.outside {
            warning(text(strings::outside_at(&transport, &since)).size(14), c)
        } else {
            text(strings::found_at(&transport, &since)).size(14).into()
        }];
        if let Some(meeting) = &peer.last_meeting {
            entry = entry.push(muted(meeting_line(meeting), c));
        }
        peers = peers.push(entry);
    }
    if snapshot.connect_failures > 0 {
        peers = peers.push(warning(
            text(strings::connect_failures(
                snapshot.connect_failures,
                snapshot.last_failure,
            ))
            .size(14),
            c,
        ));
    }
    if snapshot.large_deferred > 0 {
        peers = peers.push(warning(
            text(strings::large_deferred(snapshot.large_deferred)).size(14),
            c,
        ));
    }
    let mut items = column![
        title(strings::NEARBY_TITLE).size(20),
        muted(strings::NEARBY_NOTE, c),
        card(peers, c)
    ]
    .spacing(14);
    if !snapshot.recent.is_empty() {
        items = items.push(card(
            column![title(strings::RECENT)]
                .extend(
                    snapshot
                        .recent
                        .iter()
                        .rev()
                        .map(|meeting| muted(meeting_line(meeting), c).into()),
                )
                .spacing(6),
            c,
        ));
    }
    items = items.push(muted(strings::LOCAL_ONLY, c));
    items.align_x(Horizontal::Left).into()
}

fn meeting_line(meeting: &dto::Meeting) -> String {
    strings::meeting(
        &format::time(meeting.at),
        meeting.completed,
        meeting.initiator,
        meeting.received,
        meeting.acked,
    )
}
