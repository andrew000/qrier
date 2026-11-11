//! Світла й темна палітри (ADR-0084; орієнтир — Telegram Desktop) і стилі віджетів.

use iced::widget::{button, container, text_input};
use iced::{Background, Border, Color, Shadow, Theme, Vector, theme};

use crate::ui::state::ThemeChoice;

/// Кольори однієї теми.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Colors {
    /// Тло бічної панелі й заголовків.
    pub sidebar: Color,
    /// Тло розмови.
    pub chat: Color,
    /// Тло карток налаштувань і форм.
    pub panel: Color,
    /// Основний текст.
    pub text: Color,
    /// Другорядний текст.
    pub muted: Color,
    /// Акцент: кнопки, вибраний контакт.
    pub accent: Color,
    /// Текст на акценті.
    pub on_accent: Color,
    /// Власна бульбашка.
    pub own: Color,
    /// Чужа бульбашка.
    pub other: Color,
    /// Значок «доставлено».
    pub delivered: Color,
    /// Межі й роздільники.
    pub line: Color,
    /// Наведення.
    pub hover: Color,
    /// Небезпечна дія.
    pub danger: Color,
    /// Тло попередження.
    pub warning: Color,
}

/// Палітра теми.
#[must_use]
pub const fn colors(choice: ThemeChoice) -> Colors {
    match choice {
        ThemeChoice::Light => Colors {
            sidebar: rgb(0xff, 0xff, 0xff),
            chat: rgb(0xe6, 0xeb, 0xee),
            panel: rgb(0xff, 0xff, 0xff),
            text: rgb(0x1f, 0x23, 0x28),
            muted: rgb(0x70, 0x75, 0x79),
            accent: rgb(0x33, 0x90, 0xec),
            on_accent: rgb(0xff, 0xff, 0xff),
            own: rgb(0xef, 0xfd, 0xde),
            other: rgb(0xff, 0xff, 0xff),
            delivered: rgb(0x4f, 0xae, 0x4e),
            line: rgb(0xda, 0xdc, 0xe0),
            hover: rgb(0xf1, 0xf1, 0xf3),
            danger: rgb(0xd9, 0x3b, 0x36),
            warning: rgb(0xff, 0xf3, 0xd6),
        },
        ThemeChoice::Dark => Colors {
            sidebar: rgb(0x17, 0x21, 0x2b),
            chat: rgb(0x0e, 0x16, 0x21),
            panel: rgb(0x17, 0x21, 0x2b),
            text: rgb(0xf0, 0xf2, 0xf5),
            muted: rgb(0x70, 0x84, 0x99),
            accent: rgb(0x52, 0x88, 0xc1),
            on_accent: rgb(0xff, 0xff, 0xff),
            own: rgb(0x2b, 0x52, 0x78),
            other: rgb(0x18, 0x25, 0x33),
            delivered: rgb(0x6a, 0xc7, 0xff),
            line: rgb(0x0b, 0x12, 0x19),
            hover: rgb(0x20, 0x2b, 0x36),
            danger: rgb(0xef, 0x53, 0x50),
            warning: rgb(0x3a, 0x2f, 0x14),
        },
    }
}

const fn rgb(r: u8, g: u8, b: u8) -> Color {
    Color::from_rgb8(r, g, b)
}

/// Тема iced для стандартних віджетів (поля, перемикачі, списки) з тією самою палітрою.
#[must_use]
pub fn iced_theme(choice: ThemeChoice) -> Theme {
    let c = colors(choice);
    let name = match choice {
        ThemeChoice::Light => "Qrier світла",
        ThemeChoice::Dark => "Qrier темна",
    };
    Theme::custom(
        name,
        theme::Palette {
            background: c.panel,
            text: c.text,
            primary: c.accent,
            success: c.delivered,
            warning: c.warning,
            danger: c.danger,
        },
    )
}

/// Тло з кольором.
#[must_use]
pub fn fill(color: Color) -> container::Style {
    container::Style {
        background: Some(Background::Color(color)),
        ..container::Style::default()
    }
}

/// Бульбашка повідомлення.
#[must_use]
pub fn bubble(color: Color, text: Color) -> container::Style {
    container::Style {
        background: Some(Background::Color(color)),
        text_color: Some(text),
        border: Border {
            radius: 12.0.into(),
            ..Border::default()
        },
        shadow: Shadow {
            color: Color::from_rgba8(0, 0, 0, 0.12),
            offset: Vector::new(0.0, 1.0),
            blur_radius: 1.0,
        },
        ..container::Style::default()
    }
}

/// Системний рядок у розмові («очікуємо …»): без тіні, щоб частково прокручений рядок не малювався поза
/// областю прокрутки.
#[must_use]
pub fn pill(color: Color, text: Color) -> container::Style {
    container::Style {
        background: Some(Background::Color(color)),
        text_color: Some(text),
        border: Border {
            radius: 12.0.into(),
            ..Border::default()
        },
        ..container::Style::default()
    }
}

/// Картка (форма, розділ налаштувань).
#[must_use]
pub fn card(c: Colors) -> container::Style {
    container::Style {
        background: Some(Background::Color(c.panel)),
        text_color: Some(c.text),
        border: Border {
            radius: 10.0.into(),
            width: 1.0,
            color: c.line,
        },
        ..container::Style::default()
    }
}

/// Попередження.
#[must_use]
pub fn warning(c: Colors) -> container::Style {
    container::Style {
        background: Some(Background::Color(c.warning)),
        text_color: Some(c.text),
        border: Border {
            radius: 8.0.into(),
            ..Border::default()
        },
        ..container::Style::default()
    }
}

/// Кружок з ініціалами.
#[must_use]
pub fn avatar(color: Color) -> container::Style {
    container::Style {
        background: Some(Background::Color(color)),
        text_color: Some(Color::WHITE),
        border: Border {
            radius: 21.0.into(),
            ..Border::default()
        },
        ..container::Style::default()
    }
}

/// Колір кружка за `node_id`: той самий контакт — той самий колір.
#[must_use]
pub fn avatar_color(node_hex: &str) -> Color {
    const SET: [Color; 7] = [
        rgb(0xe1, 0x71, 0x76),
        rgb(0xf3, 0x9d, 0x50),
        rgb(0x9b, 0x7f, 0xe0),
        rgb(0x55, 0xb5, 0x5d),
        rgb(0x4f, 0xa9, 0xd8),
        rgb(0x52, 0x88, 0xc1),
        rgb(0xe0, 0x7a, 0xb4),
    ];
    let sum = node_hex
        .bytes()
        .fold(0usize, |acc, b| acc.wrapping_add(usize::from(b)));
    SET[sum % SET.len()]
}

/// Рядок контакта в списку: вибраний — акцентом, інакше прозорий із наведенням.
pub fn contact_row(c: Colors, selected: bool) -> impl Fn(&Theme, button::Status) -> button::Style {
    move |_, status| {
        let background = if selected {
            c.accent
        } else if matches!(status, button::Status::Hovered | button::Status::Pressed) {
            c.hover
        } else {
            c.sidebar
        };
        button::Style {
            background: Some(Background::Color(background)),
            text_color: if selected { c.on_accent } else { c.text },
            border: Border::default(),
            shadow: Shadow::default(),
            snap: true,
        }
    }
}

/// Плоска кнопка (меню, посилання).
pub fn flat(c: Colors) -> impl Fn(&Theme, button::Status) -> button::Style {
    move |_, status| button::Style {
        background: matches!(status, button::Status::Hovered | button::Status::Pressed)
            .then_some(Background::Color(c.hover)),
        text_color: c.accent,
        border: Border {
            radius: 6.0.into(),
            ..Border::default()
        },
        shadow: Shadow::default(),
        snap: true,
    }
}

/// Основна кнопка.
pub fn primary(c: Colors) -> impl Fn(&Theme, button::Status) -> button::Style {
    move |_, status| {
        let alpha = match status {
            button::Status::Disabled => 0.45,
            button::Status::Hovered | button::Status::Pressed => 0.88,
            button::Status::Active => 1.0,
        };
        button::Style {
            background: Some(Background::Color(Color {
                a: alpha,
                ..c.accent
            })),
            text_color: c.on_accent,
            border: Border {
                radius: 8.0.into(),
                ..Border::default()
            },
            shadow: Shadow::default(),
            snap: true,
        }
    }
}

/// Кнопка небезпечної дії.
pub fn danger(c: Colors) -> impl Fn(&Theme, button::Status) -> button::Style {
    move |_, status| button::Style {
        background: Some(Background::Color(Color {
            a: if matches!(status, button::Status::Pressed) {
                0.8
            } else {
                1.0
            },
            ..c.danger
        })),
        text_color: Color::WHITE,
        border: Border {
            radius: 8.0.into(),
            ..Border::default()
        },
        shadow: Shadow::default(),
        snap: true,
    }
}

/// Поле вводу без рамки в рядку повідомлення.
pub fn composer(c: Colors) -> impl Fn(&Theme, text_input::Status) -> text_input::Style {
    move |_, _| text_input::Style {
        background: Background::Color(c.sidebar),
        border: Border::default(),
        icon: c.muted,
        placeholder: c.muted,
        value: c.text,
        selection: Color {
            a: 0.35,
            ..c.accent
        },
    }
}
