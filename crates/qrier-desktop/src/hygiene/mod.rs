//! Що десктоп сам робить, щоб система не збирала його вміст (ADR-0100, рішення власника 2026-11-25).
//!
//! - **Вікно поза знімками екрана, записом і Recall** (Windows, лише випускна збірка): `SetWindowDisplayAffinity`
//!   з `WDA_EXCLUDEFROMCAPTURE`. Вікно відкривається прихованим і показується лише після цього, тож незахищеного
//!   кадру немає. У debug-збірці не вмикається, щоб працювали тести зі знімками ([`PROTECT_WINDOW`]).
//! - **Буфер обміну** (усі збірки): кожен запис віджетів іде через [`Private`] — обгортку кореня інтерфейсу,
//!   яка підставляє вкладеним віджетам свій [`Clipboard`]. На Windows запис позначено форматами, що виключають
//!   його з історії Win+V, хмарної синхронізації й моніторів буфера. На всіх платформах — автоочищення через
//!   [`CLEAR_AFTER`], якщо в буфері досі наш запис.
//! - **Без звіту WER** (Windows, усі збірки): [`no_crash_reports`].

use std::sync::Mutex;
use std::time::{Duration, Instant};

use iced::advanced::widget::{Operation, Tree, tree};
use iced::advanced::{
    Clipboard, Layout, Shell, Widget, clipboard, layout, mouse, overlay, renderer,
};
use iced::{Element, Event, Length, Rectangle, Size, Vector};

#[cfg(windows)]
mod windows;

/// Через скільки скопійоване з Qrier прибирається з буфера, якщо там досі наш запис (як на Android, ADR-0100).
pub const CLEAR_AFTER: Duration = Duration::from_secs(60);

/// Чи ховається вікно від знімків екрана й Recall: лише випускна збірка під Windows (рішення власника
/// 2026-11-25). Аудит — `just build-windows` запускає випускний exe з [`PROTECTION_REPORT_VARIABLE`] і вимагає
/// у звіті `affinity=0x11` (`WDA_EXCLUDEFROMCAPTURE`).
pub const PROTECT_WINDOW: bool = cfg!(all(windows, not(debug_assertions)));

/// Змінна середовища: шлях до файлу, куди застосунок після старту запише фактичний стан захисту вікна
/// (`protect_window=… affinity=…`). Для аудиту `just build-windows`; без змінної нічого не пишеться.
pub const PROTECTION_REPORT_VARIABLE: &str = "QRIER_DESKTOP_PROTECTION_REPORT";

/// Якщо задано [`PROTECTION_REPORT_VARIABLE`], записує, що ОС каже про вікно: `GetWindowDisplayAffinity` на
/// Windows, `none` деінде.
pub fn report_protection(window: &dyn iced::window::Window) {
    let Some(path) = std::env::var_os(PROTECTION_REPORT_VARIABLE) else {
        return;
    };
    #[cfg(windows)]
    let affinity = {
        use iced::window::raw_window_handle::RawWindowHandle;
        window
            .window_handle()
            .ok()
            .and_then(|handle| match handle.as_raw() {
                RawWindowHandle::Win32(win32) => windows::display_affinity(win32.hwnd.get()),
                _ => None,
            })
    };
    #[cfg(not(windows))]
    let affinity: Option<u32> = {
        let _ = window;
        None
    };
    let affinity = affinity.map_or_else(|| "none".to_owned(), |value| format!("{value:#x}"));
    let _ = std::fs::write(
        path,
        format!("protect_window={PROTECT_WINDOW} affinity={affinity}\n"),
    );
}

/// Наш запис у буфері, який треба прибрати.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Pending {
    /// Коли прибрати.
    due: Instant,
    /// Як упізнати, що в буфері досі наш запис: на Windows — номер послідовності буфера після запису, деінде —
    /// хеш тексту з випадковим ключем процесу (самого тексту застосунок не тримає).
    token: u64,
}

static PENDING: Mutex<Option<Pending>> = Mutex::new(None);

/// Хеш тексту з ключем, випадковим для процесу: збіг означає «той самий текст», а підібрати текст за хешем
/// без ключа не можна.
fn digest(text: &str) -> u64 {
    use std::hash::BuildHasher;
    static KEY: std::sync::OnceLock<std::collections::hash_map::RandomState> =
        std::sync::OnceLock::new();
    KEY.get_or_init(std::collections::hash_map::RandomState::new)
        .hash_one(text)
}

fn pending() -> std::sync::MutexGuard<'static, Option<Pending>> {
    PENDING
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// Буфер, який [`Private`] дає вкладеним віджетам: читання — як було, запис у стандартний буфер — наш.
struct PrivateClipboard<'a> {
    inner: &'a mut dyn Clipboard,
}

impl Clipboard for PrivateClipboard<'_> {
    fn read(&self, kind: clipboard::Kind) -> Option<String> {
        self.inner.read(kind)
    }

    fn write(&mut self, kind: clipboard::Kind, contents: String) {
        if kind != clipboard::Kind::Standard {
            // Primary (X11, Wayland): поля вводу iced 0.14 туди не пишуть; лишається як є.
            self.inner.write(kind, contents);
            return;
        }
        write(self.inner, contents, Instant::now());
    }
}

/// Записує скопійований текст і ставить прибирання.
fn write(inner: &mut dyn Clipboard, contents: String, now: Instant) {
    #[cfg(windows)]
    {
        let _ = inner;
        // Запис без позначок пішов би в історію Win+V: якщо наш запис не вдався, нічого не копіюється.
        let token = windows::write_private(&contents).map(u64::from);
        drop(contents);
        *pending() = token.map(|token| Pending {
            due: now + CLEAR_AFTER,
            token,
        });
    }
    #[cfg(not(windows))]
    {
        let token = digest(&contents);
        inner.write(clipboard::Kind::Standard, contents);
        *pending() = Some(Pending {
            due: now + CLEAR_AFTER,
            token,
        });
    }
}

/// Що зробити з буфером на такті годинника.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Due {
    /// Нічого.
    Nothing,
    /// Прочитати буфер і, якщо хеш тексту — `token`, записати порожній (не Windows: через `iced::clipboard`).
    ClearIfDigest(u64),
}

/// Такт годинника: якщо строк нашого запису минув, на Windows прибирає його одразу (якщо буфер з того часу не
/// змінювався), а деінде каже, що перевірити.
pub fn tick(now: Instant) -> Due {
    let mut slot = pending();
    let Some(entry) = *slot else {
        return Due::Nothing;
    };
    if now < entry.due {
        return Due::Nothing;
    }
    *slot = None;
    drop(slot);
    #[cfg(windows)]
    {
        windows::clear_if_unchanged(entry.token);
        Due::Nothing
    }
    #[cfg(not(windows))]
    {
        Due::ClearIfDigest(entry.token)
    }
}

/// Чи текст у буфері — той, що ми записали (за хешем із [`Due::ClearIfDigest`]).
#[must_use]
pub fn is_ours(text: &str, token: u64) -> bool {
    digest(text) == token
}

/// Закриття застосунку: наш запис, що ще в буфері, прибирається одразу (Windows; на Linux буфер X11 і Wayland
/// і так зникає разом із процесом, якщо менеджер буфера його не перехопив).
pub fn on_exit() {
    let entry = pending().take();
    #[cfg(windows)]
    if let Some(entry) = entry {
        windows::clear_if_unchanged(entry.token);
    }
    #[cfg(not(windows))]
    let _ = entry;
}

/// Вікно поза знімками екрана, записом і Recall (`PROTECT_WINDOW`). Повертає, чи вдалося; без Windows — `false`.
pub fn protect_window(window: &dyn iced::window::Window) -> bool {
    #[cfg(windows)]
    {
        use iced::window::raw_window_handle::RawWindowHandle;
        let Ok(handle) = window.window_handle() else {
            return false;
        };
        let RawWindowHandle::Win32(win32) = handle.as_raw() else {
            return false;
        };
        windows::set_owner(win32.hwnd.get());
        windows::exclude_from_capture(win32.hwnd.get())
    }
    #[cfg(not(windows))]
    {
        let _ = window;
        false
    }
}

/// Запам'ятовує вікно як власника буфера обміну (Windows): `SetClipboardData` вимагає власника. Без Windows —
/// нічого.
pub fn own_clipboard(window: &dyn iced::window::Window) {
    #[cfg(windows)]
    {
        use iced::window::raw_window_handle::RawWindowHandle;
        if let Ok(handle) = window.window_handle()
            && let RawWindowHandle::Win32(win32) = handle.as_raw()
        {
            windows::set_owner(win32.hwnd.get());
        }
    }
    #[cfg(not(windows))]
    let _ = window;
}

/// Падіння нативного коду без звіту WER (Windows, усі збірки): `SetErrorMode` із `SEM_NOGPFAULTERRORBOX` і
/// `SEM_FAILCRITICALERRORS`. Без Windows — нічого (core dump на Linux вимикає `qrier_core::crash`).
pub fn no_crash_reports() {
    #[cfg(windows)]
    windows::no_crash_reports();
}

/// Корінь інтерфейсу: усе, що вкладені віджети пишуть у буфер обміну, іде через наш запис.
pub struct Private<'a, Message, Theme, Renderer> {
    content: Element<'a, Message, Theme, Renderer>,
}

impl<'a, Message, Theme, Renderer> Private<'a, Message, Theme, Renderer> {
    /// Обгортає `content`.
    pub fn new(content: impl Into<Element<'a, Message, Theme, Renderer>>) -> Self {
        Self {
            content: content.into(),
        }
    }
}

impl<Message, Theme, Renderer> Widget<Message, Theme, Renderer>
    for Private<'_, Message, Theme, Renderer>
where
    Renderer: iced::advanced::Renderer,
{
    fn tag(&self) -> tree::Tag {
        self.content.as_widget().tag()
    }

    fn state(&self) -> tree::State {
        self.content.as_widget().state()
    }

    fn children(&self) -> Vec<Tree> {
        self.content.as_widget().children()
    }

    fn diff(&self, tree: &mut Tree) {
        self.content.as_widget().diff(tree);
    }

    fn size(&self) -> Size<Length> {
        self.content.as_widget().size()
    }

    fn size_hint(&self) -> Size<Length> {
        self.content.as_widget().size_hint()
    }

    fn layout(
        &mut self,
        tree: &mut Tree,
        renderer: &Renderer,
        limits: &layout::Limits,
    ) -> layout::Node {
        self.content.as_widget_mut().layout(tree, renderer, limits)
    }

    fn operate(
        &mut self,
        tree: &mut Tree,
        layout: Layout<'_>,
        renderer: &Renderer,
        operation: &mut dyn Operation,
    ) {
        self.content
            .as_widget_mut()
            .operate(tree, layout, renderer, operation);
    }

    fn update(
        &mut self,
        tree: &mut Tree,
        event: &Event,
        layout: Layout<'_>,
        cursor: mouse::Cursor,
        renderer: &Renderer,
        clipboard: &mut dyn Clipboard,
        shell: &mut Shell<'_, Message>,
        viewport: &Rectangle,
    ) {
        let mut private = PrivateClipboard { inner: clipboard };
        self.content.as_widget_mut().update(
            tree,
            event,
            layout,
            cursor,
            renderer,
            &mut private,
            shell,
            viewport,
        );
    }

    fn mouse_interaction(
        &self,
        tree: &Tree,
        layout: Layout<'_>,
        cursor: mouse::Cursor,
        viewport: &Rectangle,
        renderer: &Renderer,
    ) -> mouse::Interaction {
        self.content
            .as_widget()
            .mouse_interaction(tree, layout, cursor, viewport, renderer)
    }

    fn draw(
        &self,
        tree: &Tree,
        renderer: &mut Renderer,
        theme: &Theme,
        style: &renderer::Style,
        layout: Layout<'_>,
        cursor: mouse::Cursor,
        viewport: &Rectangle,
    ) {
        self.content
            .as_widget()
            .draw(tree, renderer, theme, style, layout, cursor, viewport);
    }

    fn overlay<'b>(
        &'b mut self,
        tree: &'b mut Tree,
        layout: Layout<'b>,
        renderer: &Renderer,
        viewport: &Rectangle,
        translation: Vector,
    ) -> Option<overlay::Element<'b, Message, Theme, Renderer>> {
        self.content
            .as_widget_mut()
            .overlay(tree, layout, renderer, viewport, translation)
            .map(|content| overlay::Element::new(Box::new(PrivateOverlay { content })))
    }
}

/// Накладка (спадний список, підказка) з тим самим буфером, що й корінь.
struct PrivateOverlay<'a, Message, Theme, Renderer> {
    content: overlay::Element<'a, Message, Theme, Renderer>,
}

impl<Message, Theme, Renderer> overlay::Overlay<Message, Theme, Renderer>
    for PrivateOverlay<'_, Message, Theme, Renderer>
where
    Renderer: iced::advanced::Renderer,
{
    fn layout(&mut self, renderer: &Renderer, bounds: Size) -> layout::Node {
        self.content.as_overlay_mut().layout(renderer, bounds)
    }

    fn draw(
        &self,
        renderer: &mut Renderer,
        theme: &Theme,
        style: &renderer::Style,
        layout: Layout<'_>,
        cursor: mouse::Cursor,
    ) {
        self.content
            .as_overlay()
            .draw(renderer, theme, style, layout, cursor);
    }

    fn update(
        &mut self,
        event: &Event,
        layout: Layout<'_>,
        cursor: mouse::Cursor,
        renderer: &Renderer,
        clipboard: &mut dyn Clipboard,
        shell: &mut Shell<'_, Message>,
    ) {
        let mut private = PrivateClipboard { inner: clipboard };
        self.content
            .as_overlay_mut()
            .update(event, layout, cursor, renderer, &mut private, shell);
    }

    fn operate(&mut self, layout: Layout<'_>, renderer: &Renderer, operation: &mut dyn Operation) {
        self.content
            .as_overlay_mut()
            .operate(layout, renderer, operation);
    }

    fn mouse_interaction(
        &self,
        layout: Layout<'_>,
        cursor: mouse::Cursor,
        renderer: &Renderer,
    ) -> mouse::Interaction {
        self.content
            .as_overlay()
            .mouse_interaction(layout, cursor, renderer)
    }

    fn overlay<'b>(
        &'b mut self,
        layout: Layout<'b>,
        renderer: &Renderer,
    ) -> Option<overlay::Element<'b, Message, Theme, Renderer>> {
        self.content
            .as_overlay_mut()
            .overlay(layout, renderer)
            .map(|content| overlay::Element::new(Box::new(PrivateOverlay { content })))
    }
}

impl<'a, Message, Theme, Renderer> From<Private<'a, Message, Theme, Renderer>>
    for Element<'a, Message, Theme, Renderer>
where
    Message: 'a,
    Theme: 'a,
    Renderer: iced::advanced::Renderer + 'a,
{
    fn from(private: Private<'a, Message, Theme, Renderer>) -> Self {
        Element::new(private)
    }
}
