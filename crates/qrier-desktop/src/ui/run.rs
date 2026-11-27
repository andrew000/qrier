//! Тонкий адаптер між чистим [`Ui`] і iced (ADR-0084): кожен [`Effect`] стає `Task` над [`App`] у виконавці
//! tokio, діалоги файлів ідуть у блокувальний потік, події ядра й такт годинника — підписки. Логіки рішень
//! тут немає: вона в `Ui::update`.

use std::hash::{Hash, Hasher};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use iced::futures::channel::mpsc;
use iced::futures::stream::{self, BoxStream, StreamExt};
use iced::{Event, Subscription, Task, Theme, event, keyboard, mouse, time, window};
use qrier_core::card;

use crate::app::{self, App, Config};
use crate::dto;
use crate::hygiene;
use crate::strings;
use crate::ui::state::{Effect, Message, ThemeChoice, Ui};
use crate::ui::{theme, view};

/// Поступ створення профілю, який пише блокувальний потік і читає такт.
#[derive(Default)]
struct Progress {
    done: AtomicU64,
    total: AtomicU64,
}

/// Приймач подій ядра для підписки: береться один раз, підписка живе весь час роботи.
#[derive(Clone)]
struct Feed(Arc<Mutex<Option<mpsc::UnboundedReceiver<dto::Event>>>>);

impl Hash for Feed {
    fn hash<H: Hasher>(&self, state: &mut H) {
        "qrier-core-events".hash(state);
    }
}

/// Стан застосунку iced.
pub struct Shell {
    ui: Ui,
    app: Arc<App>,
    progress: Arc<Progress>,
    feed: Feed,
    exit_after: Option<Duration>,
}

impl Shell {
    /// Застосунок над `config`; `exit_after` — закрити вікно самому через стільки часу (перевірка запуску).
    fn boot(
        config: Config,
        theme: ThemeChoice,
        exit_after: Option<Duration>,
    ) -> (Self, Task<Message>) {
        let (sender, receiver) = mpsc::unbounded();
        let sink: app::Sink = Arc::new(move |event| {
            let _ = sender.unbounded_send(event);
        });
        let (ui, effects) = Ui::new(Instant::now(), theme);
        let mut shell = Self {
            ui,
            app: Arc::new(App::new(config, sink)),
            progress: Arc::default(),
            feed: Feed(Arc::new(Mutex::new(Some(receiver)))),
            exit_after,
        };
        let task = shell.perform_all(effects);
        (shell, Task::batch([window_hygiene(), task]))
    }

    fn update(&mut self, message: Message) -> Task<Message> {
        let clipboard = match message {
            Message::Tick(now) => clear_clipboard(now),
            _ => Task::none(),
        };
        Task::batch([clipboard, self.react(message)])
    }

    fn react(&mut self, message: Message) -> Task<Message> {
        let tick = matches!(message, Message::Tick(_));
        let mut effects = self.ui.update(message);
        if tick {
            // Після такту, щоб `Ui` уже знав поточний час.
            if self.ui.create.busy {
                let total = self.progress.total.load(Ordering::Relaxed);
                if total > 0 {
                    let done = self.progress.done.load(Ordering::Relaxed);
                    effects.extend(self.ui.update(Message::CreateProgress(done, total)));
                }
            }
            if self.ui.unlocked() {
                effects.extend(self.ui.update(Message::Discovery(self.app.discovery())));
            }
        }
        self.perform_all(effects)
    }

    fn perform_all(&mut self, effects: Vec<Effect>) -> Task<Message> {
        Task::batch(effects.into_iter().map(|effect| self.perform(effect)))
    }

    fn perform(&self, effect: Effect) -> Task<Message> {
        let app = Arc::clone(&self.app);
        match effect {
            Effect::LoadState => {
                Task::perform(async move { app.state().await }, Message::StateLoaded)
            }
            Effect::Create {
                pin,
                size,
                insecure,
            } => {
                let progress = Arc::clone(&self.progress);
                progress.done.store(0, Ordering::Relaxed);
                progress.total.store(0, Ordering::Relaxed);
                Task::perform(
                    async move {
                        let report = move |done, total| {
                            progress.done.store(done, Ordering::Relaxed);
                            progress.total.store(total, Ordering::Relaxed);
                        };
                        reply(app.create(pin.into_inner(), size, insecure, report).await)
                    },
                    Message::Opened,
                )
            }
            Effect::Unlock(pin) => Task::perform(
                async move { reply(app.unlock(pin.into_inner()).await) },
                Message::Opened,
            ),
            Effect::Lock => Task::perform(async move { reply(app.lock().await) }, Message::Locked),
            Effect::Nuke => Task::perform(async move { reply(app.nuke().await) }, Message::Nuked),
            Effect::AddPin { kind, normal, new } => Task::perform(
                async move {
                    reply(
                        app.set_pin(kind, normal.into_inner(), new.into_inner())
                            .await,
                    )
                },
                move |result| Message::PinAdded(kind, result),
            ),
            Effect::ChangePin { current, new } => Task::perform(
                async move { reply(app.change_pin(current.into_inner(), new.into_inner()).await) },
                Message::PinChanged,
            ),
            Effect::ExportCard(days) => Task::perform(
                async move { reply(export_card(&app, days).await) },
                move |result| Message::CardSaved(days, result),
            ),
            Effect::PickCard => Task::perform(
                async move { reply(pick_card(&app).await) },
                Message::CardPicked,
            ),
            Effect::AddContact {
                token,
                mutual,
                label,
            } => Task::perform(
                async move { reply(app.add_contact(token, mutual, label).await) },
                Message::ContactAdded,
            ),
            Effect::LoadContacts => Task::perform(
                async move { reply(app.contacts().await) },
                Message::Contacts,
            ),
            Effect::LoadMine => Task::perform(
                async move { reply(app.my_fingerprint().await) },
                Message::Mine,
            ),
            Effect::LoadConversation(node) => Task::perform(
                {
                    let node = node.clone();
                    async move { reply(app.conversation(&node).await) }
                },
                move |result| Message::Conversation(node.clone(), result),
            ),
            Effect::LoadRequests => Task::perform(
                async move { reply(app.requests().await) },
                Message::Requests,
            ),
            Effect::LoadRequestConversation(node) => Task::perform(
                {
                    let node = node.clone();
                    async move { reply(app.request_conversation(&node).await) }
                },
                move |result| Message::Conversation(node.clone(), result),
            ),
            Effect::LoadRequestFingerprint(node) => Task::perform(
                {
                    let node = node.clone();
                    async move { reply(app.request_fingerprint(&node).await) }
                },
                move |result| Message::RequestFingerprint(node.clone(), result),
            ),
            Effect::AcceptRequest(node) => Task::perform(
                {
                    let node = node.clone();
                    async move { reply(app.accept_request(&node).await) }
                },
                move |result| Message::RequestAccepted(node.clone(), result),
            ),
            Effect::DeclineRequest(node) => Task::perform(
                {
                    let node = node.clone();
                    async move { reply(app.decline_request(&node).await) }
                },
                move |result| Message::RequestDeclined(node.clone(), result),
            ),
            Effect::DeleteContact(node) => Task::perform(
                {
                    let node = node.clone();
                    async move { reply(app.delete_contact(&node).await) }
                },
                move |result| Message::ContactDeleted(node.clone(), result),
            ),
            Effect::Send { node, text } => Task::perform(
                {
                    let node = node.clone();
                    async move { reply(app.send(&node, text).await) }
                },
                move |result| Message::Sent(node.clone(), result),
            ),
            Effect::SetLabel { node, label } => Task::perform(
                async move { reply(app.set_label(&node, label).await) },
                Message::Updated,
            ),
            Effect::Verify(node) => Task::perform(
                async move { reply(app.verify(&node).await) },
                Message::Updated,
            ),
            Effect::SetPresence(passive) => Task::perform(
                async move { reply(app.set_presence(passive).await) },
                Message::Updated,
            ),
            Effect::LoadStatus => {
                Task::perform(async move { reply(app.status().await) }, Message::Status)
            }
            Effect::LoadNearby => Task::done(Message::Nearby(app.nearby())),
            Effect::Focus(field) => iced::widget::operation::focus(view::field_id(field)),
            // Сховище закривається штатно: журнал застосовано, час файлів заморожено (ADR-0077).
            // Скопійоване з Qrier, що досі в буфері, прибирається (ADR-0100).
            Effect::Exit => Task::perform(
                async move {
                    let _ = app.lock().await;
                    hygiene::on_exit();
                },
                |()| (),
            )
            .then(|()| iced::exit()),
        }
    }

    /// Корінь у [`hygiene::Private`]: усе, що віджети копіюють, іде через наш буфер обміну (ADR-0100).
    fn view(&self) -> iced::Element<'_, Message> {
        hygiene::Private::new(view::view(&self.ui)).into()
    }

    fn title(&self) -> String {
        strings::APP.to_owned()
    }

    fn theme(&self) -> Theme {
        theme::iced_theme(self.ui.theme)
    }

    fn subscription(&self) -> Subscription<Message> {
        let mut subscriptions = vec![
            time::every(self.ui.tick_every()).map(Message::Tick),
            event::listen_with(activity),
            window::close_requests().map(|_| Message::CloseRequested),
            Subscription::run_with(self.feed.clone(), core_events),
        ];
        if let Some(after) = self.exit_after {
            subscriptions.push(time::every(after).map(|_| Message::CloseRequested));
        }
        Subscription::batch(subscriptions)
    }
}

/// Вікно застосунку стає власником буфера обміну (Windows), а у випускній збірці під Windows ховається від
/// знімків екрана й Recall і лише тоді показується (ADR-0100). Завдання `boot` iced виконує вже після того, як
/// головне вікно відкрито, тож `oldest` його знаходить; у випускній збірці воно відкривається прихованим
/// (`run`), і незахищеного кадру немає.
fn window_hygiene() -> Task<Message> {
    window::oldest().and_then(|id| {
        window::run(id, |window| {
            hygiene::own_clipboard(window);
            if hygiene::PROTECT_WINDOW {
                hygiene::protect_window(window);
            }
            hygiene::report_protection(window);
        })
        .then(move |()| {
            if hygiene::PROTECT_WINDOW {
                window::set_mode(id, window::Mode::Windowed)
            } else {
                Task::none()
            }
        })
    })
}

/// Такт годинника: строк скопійованого минув — прибрати з буфера, якщо там досі наш текст (ADR-0100). На
/// Windows це робить [`hygiene::tick`] сам; деінде — через буфер iced: прочитати й порівняти хеш.
fn clear_clipboard(now: Instant) -> Task<Message> {
    match hygiene::tick(now) {
        hygiene::Due::Nothing => Task::none(),
        hygiene::Due::ClearIfDigest(token) => iced::clipboard::read().then(move |text| {
            if text.is_some_and(|text| hygiene::is_ours(&text, token)) {
                iced::clipboard::write(String::new())
            } else {
                Task::none()
            }
        }),
    }
}

/// Помилка застосунку → помилка для інтерфейсу.
fn reply<T>(result: Result<T, app::Failure>) -> Result<T, dto::Failure> {
    result.map_err(|failure| failure.to_dto())
}

/// Дії користувача для автоблокування: натискання миші, клавіші, прокрутка.
fn activity(event: Event, _: event::Status, _: window::Id) -> Option<Message> {
    match event {
        Event::Mouse(mouse::Event::ButtonPressed(_) | mouse::Event::WheelScrolled { .. })
        | Event::Keyboard(keyboard::Event::KeyPressed { .. }) => {
            Some(Message::Activity(Instant::now()))
        }
        _ => None,
    }
}

fn core_events(feed: &Feed) -> BoxStream<'static, Message> {
    let receiver = feed
        .0
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .take();
    match receiver {
        Some(receiver) => receiver.map(Message::Core).boxed(),
        None => stream::pending().boxed(),
    }
}

/// Власна картка у файл, вибраний у діалозі ОС; шлях до інтерфейсу не доходить. `false` — діалог скасовано.
async fn export_card(app: &App, days: u64) -> Result<bool, app::Failure> {
    let bytes = app.export_card(days).await?;
    tokio::task::spawn_blocking(move || {
        let Some(path) = rfd::FileDialog::new()
            .set_title(strings::EXPORT_CARD.trim_end_matches('…'))
            .set_file_name(format!("qrier.{}", card::EXTENSION))
            .add_filter(strings::APP, &[card::EXTENSION])
            .save_file()
        else {
            return Ok(false);
        };
        std::fs::write(&path, &bytes).map_err(|error| app::Failure::Other(error.to_string()))?;
        Ok(true)
    })
    .await
    .map_err(|error| app::Failure::Other(error.to_string()))?
}

/// Файл картки з діалогу ОС → попередній перегляд; `None` — діалог скасовано.
async fn pick_card(app: &App) -> Result<Option<dto::CardPreview>, app::Failure> {
    let bytes = tokio::task::spawn_blocking(|| {
        let picked: Option<PathBuf> = rfd::FileDialog::new()
            .set_title(strings::IMPORT_CARD.trim_end_matches('…'))
            .add_filter(strings::APP, &[card::EXTENSION])
            .pick_file();
        picked.map(|path| app::read_card_file(&path)).transpose()
    })
    .await
    .map_err(|error| app::Failure::Other(error.to_string()))??;
    match bytes {
        Some(bytes) => app.inspect_card(&bytes).await.map(Some),
        None => Ok(None),
    }
}

/// Запускає вікно. `fonts` — вбудовані шрифти.
///
/// # Помилки
///
/// Якщо iced не створив вікна чи рендерера.
pub fn run(
    config: Config,
    theme: ThemeChoice,
    exit_after: Option<Duration>,
    fonts: &[&'static [u8]],
) -> iced::Result {
    let mut application = iced::application(
        move || Shell::boot(config.clone(), theme, exit_after),
        Shell::update,
        Shell::view,
    )
    .title(Shell::title)
    .theme(Shell::theme)
    .subscription(Shell::subscription)
    .settings(iced::Settings {
        default_font: view::INTER,
        default_text_size: iced::Pixels(15.0),
        ..iced::Settings::default()
    })
    .window(window::Settings {
        size: iced::Size::new(1000.0, 700.0),
        min_size: Some(iced::Size::new(760.0, 540.0)),
        exit_on_close_request: false,
        // Випускна збірка під Windows: вікно показується лише після захисту від знімків (`window_hygiene`).
        visible: !hygiene::PROTECT_WINDOW,
        ..window::Settings::default()
    });
    for font in fonts {
        application = application.font(*font);
    }
    application.run()
}
