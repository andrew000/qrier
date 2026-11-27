//! Команди headless-вузла над `qrier-core`. Розбір аргументів власний, щоб не додавати залежність
//! (план §6.3). PIN читається зі стандартного вводу, по рядку на профіль, а не з аргументів: аргументи
//! видно в списку процесів.
//!
//! ```text
//! qrier-cli init <профіль> <секрети> [--size 256|512|1024|2048|4096] [--insecure-secrets-file]
//! qrier-cli card <профіль> <секрети> <файл.qrier-card> [--days N]
//! qrier-cli add-contact <профіль> <секрети> <файл.qrier-card> [--mutual]
//! qrier-cli verify <профіль> <секрети> <node_id>
//! qrier-cli fingerprint <node_id> | fingerprint <профіль> <секрети>
//! qrier-cli bench-fingerprint [--repeat N] [--m <МіБ> --t <N>]
//! qrier-cli send <профіль> <секрети> <node_id> <текст> [--short]
//! qrier-cli inbox <профіль> <секрети>
//! qrier-cli pin <профіль> <секрети> --own|--second-profile|--nuke
//! qrier-cli wipe <профіль> <секрети>
//! qrier-cli run <профіль> <секрети> [--passive] [--seconds N] [--remeet N]
//! qrier-cli meet <профіль A> <секрети A> <профіль B> <секрети B>
//! ```
//!
//! **Секрети** — pepper і власний ключ тегів першого контакту — лежать у keystore ОС (`qrier-keystore`,
//! ADR-0072); `<секрети>` — шлях до файла поза каталогом профілю, де keystore тримає свій запис (під
//! Windows — блоб DPAPI). Без keystore ОС секрети можна тримати у звичайному файлі лише явним прапорцем
//! `--insecure-secrets-file`, з попередженням: хто скопіює цей файл разом із профілем, перебирає PIN
//! офлайн.

use core::fmt;

use std::fs;
use std::io::{self, BufRead, Write};
use std::path::Path;

use qrier_core::NodeError;
use qrier_core::api::Core;
use qrier_core::card;
use qrier_core::fingerprint::{self, Fingerprint};
use qrier_core::node::{MeetingReport, Node, NodeParams};
use qrier_core::pipe::{PipeConfig, run_meeting};
use qrier_core::profile::{self, CoreError, Size};
use qrier_core::run::{Command, CoreEvent, REMEET, RunConfig, RunError};
use qrier_crypto::{CryptoError, NodeId, SenderForm, SlotKind, SlotParams};
use qrier_keystore::{KeystoreError, SecretStore, insecure_file};
use qrier_store::{ProfileSize, StoreError};
use qrier_sync::{LinkClass, Role};
use qrier_transport::{DynTransport, Presence, TransportError};
use qrier_transport_lan::LanTransport;
use rand_core::CryptoRng;
use zeroize::Zeroizing;

/// Найменша довжина PIN (`docs/plan-core.md`, вимога 3; ADR-0013).
pub const MIN_PIN_LEN: usize = profile::MIN_PIN_LEN;
/// Довжина запасного файла секретів: pepper і ключ тегів першого контакту.
pub const SECRETS_LEN: usize = qrier_keystore::SECRETS_LEN;
/// Строк дії картки за замовчуванням, діб.
pub const CARD_DAYS: u64 = 30;
/// Найбільша кількість записів, які показує `inbox`.
pub const INBOX_LIMIT: u32 = 1_000;
/// Попередження, яке друкує кожна команда з запасним файлом секретів.
pub const INSECURE_WARNING: &str = "УВАГА: секрети профілю у звичайному файлі (--insecure-secrets-file): \
     хто скопіює цей файл разом із профілем, перебирає PIN офлайн";

/// Доказ роботи потрібен лише каналам, а на етапі 1 їх немає (ADR-0011): значення не діють.
const SECONDS_PER_DAY: u64 = 86_400;

/// Помилка команди.
#[derive(Debug)]
pub enum CliError {
    /// Неправильні аргументи; текст пояснює, які.
    Usage(String),
    /// PIN коротший за [`MIN_PIN_LEN`] або його немає у вводі.
    Pin,
    /// PIN не відкриває профіль.
    WrongPin,
    /// Вхідні дані не мають потрібної форми.
    BadInput(&'static str),
    /// Введення або виведення.
    Io(io::Error),
    /// Вузол.
    Node(NodeError),
    /// Транспорт.
    Transport(TransportError),
    /// Сховище секретів.
    Keystore(KeystoreError),
    /// Файл картки.
    Card(card::CardFileError),
}

impl fmt::Display for CliError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Usage(text) => write!(f, "{text}"),
            Self::Pin => write!(f, "PIN має містити щонайменше {MIN_PIN_LEN} символів"),
            Self::WrongPin => f.write_str("PIN не відкриває профіль"),
            Self::BadInput(what) => write!(f, "неправильні дані: {what}"),
            Self::Io(error) => write!(f, "введення або виведення: {error}"),
            Self::Node(error) => write!(f, "{error}"),
            Self::Transport(error) => write!(f, "транспорт: {error}"),
            Self::Keystore(error) => write!(f, "секрети: {error}"),
            Self::Card(error) => write!(f, "{error}"),
        }
    }
}

impl std::error::Error for CliError {}

impl From<io::Error> for CliError {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

impl From<RunError> for CliError {
    fn from(error: RunError) -> Self {
        match error {
            RunError::Node(error) => Self::Node(error),
            RunError::Transport(error) => Self::Transport(error),
        }
    }
}

impl From<TransportError> for CliError {
    fn from(error: TransportError) -> Self {
        Self::Transport(error)
    }
}

impl From<NodeError> for CliError {
    fn from(error: NodeError) -> Self {
        Self::Node(error)
    }
}

impl From<StoreError> for CliError {
    fn from(error: StoreError) -> Self {
        Self::Node(NodeError::Store(error))
    }
}

impl From<CryptoError> for CliError {
    fn from(error: CryptoError) -> Self {
        Self::Node(NodeError::Crypto(error))
    }
}

impl From<KeystoreError> for CliError {
    fn from(error: KeystoreError) -> Self {
        Self::Keystore(error)
    }
}

impl From<CoreError> for CliError {
    fn from(error: CoreError) -> Self {
        match error {
            CoreError::WrongPin => Self::WrongPin,
            CoreError::ShortPin => Self::Pin,
            CoreError::Node(error) => Self::Node(error),
            CoreError::Keystore(error) => Self::Keystore(error),
            CoreError::Store(error) => Self::Node(NodeError::Store(error)),
            CoreError::Crypto(error) => Self::Node(NodeError::Crypto(error)),
            _ => Self::BadInput("профіль"),
        }
    }
}

/// Що команда отримує ззовні: час, випадковість і потоки. Дві випадковості, бо `meet` веде два вузли.
pub struct Env<'a, R: CryptoRng + ?Sized> {
    /// Поточний час Unix, секунди.
    pub now: u64,
    /// Випадковість першого вузла.
    pub rng: &'a mut R,
    /// Випадковість другого вузла в `meet`.
    pub second_rng: &'a mut R,
    /// Стандартний ввід: PIN, у `run` далі — команди. `Send`: у `run` ввід читає окремий потік, щоб події
    /// друкувалися одразу, а не лише між командами.
    pub input: &'a mut (dyn BufRead + Send),
    /// Стандартний вивід.
    pub out: &'a mut dyn Write,
    /// Куди друкувати підказку перед кожним PIN: стандартний потік помилок, якщо ввід — термінал, інакше
    /// `None`. Без підказки команда, що чекає PIN, виглядала як зависання; у конвеєрі вивід не змінюється.
    pub prompt: Option<&'a mut dyn Write>,
}

/// Підказка перед PIN.
const PIN: &str = "PIN: ";

impl<R: CryptoRng + ?Sized> Env<'_, R> {
    /// Рядок PIN зі вводу; спершу — підказка `label`, якщо задано `prompt`.
    fn pin(&mut self, label: &str) -> Result<Zeroizing<String>, CliError> {
        if let Some(prompt) = self.prompt.as_mut() {
            write!(prompt, "{label}")?;
            prompt.flush()?;
        }
        read_pin(self.input)
    }
}

/// Виконує команду. `run` потребує власної випадковості для завдання вузла в іншому потоці:
/// `node_rng` дає її.
///
/// # Помилки
///
/// [`CliError`].
pub fn run<R, N>(
    args: &[String],
    env: &mut Env<'_, R>,
    node_rng: impl FnOnce() -> N,
) -> Result<(), CliError>
where
    R: CryptoRng + Send + ?Sized,
    N: CryptoRng + Send + 'static,
{
    let (command, rest) = args.split_first().ok_or_else(|| CliError::Usage(usage()))?;
    let options = Options::parse(rest)?;
    match (command.as_str(), options.positional.as_slice()) {
        ("init", [profile, secrets]) => init(profile, secrets, &options, env),
        ("card", [profile, secrets, file]) => card(profile, secrets, file, &options, env),
        ("add-contact", [profile, secrets, file]) => {
            add_contact(profile, secrets, file, &options, env)
        }
        ("verify", [profile, secrets, peer]) => verify(profile, secrets, peer, &options, env),
        ("fingerprint", [peer]) => {
            let node = node_id_of(peer)?;
            writeln!(env.out, "fingerprint {}", compute(&node)?)?;
            Ok(())
        }
        ("bench-fingerprint", []) => bench_fingerprint(&options, env),
        ("fingerprint", [profile, secrets]) => {
            let mut node = open(
                profile,
                secrets,
                &options,
                env.pin(PIN)?,
                env.out,
                env.now,
                env.rng,
            )?;
            let own = stored_or_computed(&mut node)?;
            close(node, env.now)?;
            writeln!(env.out, "fingerprint {own}")?;
            Ok(())
        }
        ("send", [profile, secrets, peer, text]) => {
            send(profile, secrets, peer, text, &options, env)
        }
        ("inbox", [profile, secrets]) => inbox(profile, secrets, &options, env),
        ("requests", [profile, secrets]) => requests(profile, secrets, &options, env),
        ("accept", [profile, secrets, peer]) => {
            decide(profile, secrets, peer, Decision::Accept, &options, env)
        }
        ("decline", [profile, secrets, peer]) => {
            decide(profile, secrets, peer, Decision::Decline, &options, env)
        }
        ("delete-contact", [profile, secrets, peer]) => {
            decide(profile, secrets, peer, Decision::Delete, &options, env)
        }
        ("pin", [profile, secrets]) => pin(profile, secrets, &options, env),
        ("wipe", [profile, secrets]) => wipe(profile, secrets, &options, env),
        ("run", [profile, secrets]) => run_node(profile, secrets, &options, env, node_rng()),
        ("meet", [profile_a, secrets_a, profile_b, secrets_b]) => meet(
            [profile_a, secrets_a],
            [profile_b, secrets_b],
            &options,
            env,
        ),
        _ => Err(CliError::Usage(usage())),
    }
}

/// Довідка.
#[must_use]
pub fn usage() -> String {
    [
        "використання:",
        "  qrier-cli init <профіль> <секрети> [--size 256|512|1024|2048|4096] [--insecure-secrets-file]",
        "  qrier-cli card <профіль> <секрети> <файл.qrier-card> [--days N]",
        "  qrier-cli add-contact <профіль> <секрети> <файл.qrier-card> [--mutual]",
        "  qrier-cli verify <профіль> <секрети> <node_id>",
        "  qrier-cli fingerprint <node_id> | fingerprint <профіль> <секрети>",
        "  qrier-cli bench-fingerprint [--repeat N] [--m <МіБ> --t <N>]",
        "  qrier-cli send <профіль> <секрети> <node_id> <текст> [--short]",
        "  qrier-cli inbox <профіль> <секрети>",
        "  qrier-cli requests <профіль> <секрети>",
        "  qrier-cli accept <профіль> <секрети> <node_id> | decline <профіль> <секрети> <node_id>",
        "  qrier-cli delete-contact <профіль> <секрети> <node_id>",
        "  qrier-cli pin <профіль> <секрети> --own|--second-profile|--nuke",
        "  qrier-cli wipe <профіль> <секрети>",
        "  qrier-cli run <профіль> <секрети> [--passive] [--seconds N] [--remeet N]",
        "  qrier-cli meet <профіль A> <секрети A> <профіль B> <секрети B>",
        "PIN читається зі стандартного вводу, по рядку на профіль; `pin` бере поточний PIN і новий.",
        "У `run` наступні рядки вводу — команди `send <node_id> <текст>`.",
        "Без keystore ОС секрети — лише у файлі з явним --insecure-secrets-file.",
    ]
    .join("\n")
}

/// Розібрані аргументи після команди.
struct Options {
    positional: Vec<String>,
    size: ProfileSize,
    days: u64,
    short: bool,
    passive: bool,
    seconds: Option<u64>,
    remeet: u64,
    mutual: bool,
    insecure: bool,
    slot: Option<SlotKind>,
    /// `pin --own`: змінити PIN самого профілю (ADR-0101).
    own: bool,
    /// `bench-fingerprint --repeat`.
    repeat: u32,
    /// `bench-fingerprint --m`, МіБ.
    bench_mib: Option<u32>,
    /// `bench-fingerprint --t`.
    bench_t: Option<u32>,
    #[cfg(feature = "test-support")]
    test: Option<TestProfile>,
}

/// Малий профіль і швидкий Argon2 лише для тестів (фіча `test-support`).
#[cfg(feature = "test-support")]
#[derive(Clone, Copy)]
struct TestProfile {
    file_len: u64,
}

impl Options {
    /// Параметри Argon2id: за ADR-0013, а в тестовому профілі найменші, які дозволяє `qrier-crypto`.
    fn slot_params(&self) -> SlotParams {
        #[cfg(feature = "test-support")]
        if self.test.is_some() {
            return SlotParams {
                mem_kib: qrier_crypto::pin_slots::MIN_MEM_KIB,
                iterations: 1,
                parallelism: 1,
            };
        }
        SlotParams::default()
    }

    fn size(&self) -> Size {
        #[cfg(feature = "test-support")]
        if let Some(test) = self.test {
            return Size::Test(test.file_len);
        }
        Size::Standard(self.size)
    }

    fn parse(args: &[String]) -> Result<Self, CliError> {
        let mut options = Self {
            positional: Vec::new(),
            size: ProfileSize::M256,
            days: CARD_DAYS,
            short: false,
            passive: false,
            seconds: None,
            remeet: REMEET.as_secs(),
            mutual: false,
            insecure: false,
            slot: None,
            own: false,
            repeat: qrier_core::bench::REPEATS,
            bench_mib: None,
            bench_t: None,
            #[cfg(feature = "test-support")]
            test: None,
        };
        let mut args = args.iter();
        while let Some(arg) = args.next() {
            match arg.as_str() {
                "--size" => options.size = size_of(next_value(&mut args, "--size")?)?,
                "--days" => {
                    options.days = next_value(&mut args, "--days")?
                        .parse()
                        .ok()
                        .filter(|days| (1..=365).contains(days))
                        .ok_or_else(|| CliError::Usage("--days: від 1 до 365".into()))?;
                }
                "--short" => options.short = true,
                "--passive" => options.passive = true,
                "--mutual" => options.mutual = true,
                "--insecure-secrets-file" => options.insecure = true,
                "--own" => options.own = true,
                "--second-profile" => options.slot = Some(SlotKind::Profile),
                "--nuke" => options.slot = Some(SlotKind::Nuke),
                "--seconds" => {
                    options.seconds =
                        Some(positive(next_value(&mut args, "--seconds")?, "--seconds")?);
                }
                "--repeat" => {
                    options.repeat =
                        small(next_value(&mut args, "--repeat")?, "--repeat", 1..=100)?;
                }
                "--m" => {
                    options.bench_mib =
                        Some(small(next_value(&mut args, "--m")?, "--m", 1..=1024)?);
                }
                "--t" => {
                    options.bench_t = Some(small(next_value(&mut args, "--t")?, "--t", 1..=16)?)
                }
                "--remeet" => {
                    options.remeet = positive(next_value(&mut args, "--remeet")?, "--remeet")?;
                }
                #[cfg(feature = "test-support")]
                "--test-file-len" => {
                    let file_len = next_value(&mut args, "--test-file-len")?
                        .parse()
                        .map_err(|_| CliError::Usage("--test-file-len".into()))?;
                    options.test = Some(TestProfile { file_len });
                }
                other if other.starts_with("--") => {
                    return Err(CliError::Usage(format!("невідомий параметр {other}")));
                }
                other => options.positional.push(other.to_string()),
            }
        }
        Ok(options)
    }
}

/// Ціле число в межах.
fn small(text: &str, name: &str, range: core::ops::RangeInclusive<u32>) -> Result<u32, CliError> {
    text.parse()
        .ok()
        .filter(|value| range.contains(value))
        .ok_or_else(|| {
            CliError::Usage(format!(
                "{name}: ціле від {} до {}",
                range.start(),
                range.end()
            ))
        })
}

/// `bench-fingerprint`: час Argon2id відбитка для кожного рядка таблиці параметрів, пам'ять процесу й
/// SHA-256 на 64 КіБ (`docs/research/crypto-v2.md`, розділ 3.2). Профіль не потрібен.
fn bench_fingerprint<R: CryptoRng + ?Sized>(
    options: &Options,
    env: &mut Env<'_, R>,
) -> Result<(), CliError> {
    let single;
    let rows: &[(u32, u32)] = match (options.bench_mib, options.bench_t) {
        (Some(mib), Some(t)) => {
            single = [(mib, t)];
            &single
        }
        (None, None) => &qrier_core::bench::TABLE,
        _ => return Err(CliError::Usage("--m і --t задаються разом".into())),
    };
    let report = qrier_core::bench::fingerprint_bench(rows, options.repeat, |_, _| {})
        .map_err(|_| CliError::BadInput("параметри Argon2id"))?;
    write!(env.out, "{}", report.to_text())?;
    Ok(())
}

/// Ціле число секунд від 1.
fn positive(text: &str, name: &str) -> Result<u64, CliError> {
    text.parse()
        .ok()
        .filter(|value| *value > 0)
        .ok_or_else(|| CliError::Usage(format!("{name}: ціле число секунд від 1")))
}

fn next_value<'a>(
    args: &mut impl Iterator<Item = &'a String>,
    name: &str,
) -> Result<&'a str, CliError> {
    args.next()
        .map(String::as_str)
        .ok_or_else(|| CliError::Usage(format!("{name}: потрібне значення")))
}

fn size_of(text: &str) -> Result<ProfileSize, CliError> {
    Ok(match text {
        "256" => ProfileSize::M256,
        "512" => ProfileSize::M512,
        "1024" => ProfileSize::G1,
        "2048" => ProfileSize::G2,
        "4096" => ProfileSize::G4,
        _ => {
            return Err(CliError::Usage(
                "--size: 256, 512, 1024, 2048 або 4096".into(),
            ));
        }
    })
}

fn read_pin(input: &mut dyn BufRead) -> Result<Zeroizing<String>, CliError> {
    let mut line = Zeroizing::new(String::new());
    if input.read_line(&mut line)? == 0 {
        return Err(CliError::Pin);
    }
    let pin = Zeroizing::new(line.trim_end_matches(['\n', '\r']).to_string());
    if pin.chars().count() < MIN_PIN_LEN {
        return Err(CliError::Pin);
    }
    Ok(pin)
}

/// Сховище секретів: keystore ОС або, лише явно, запасний файл із попередженням у вивід.
fn secrets(
    path: &str,
    options: &Options,
    out: &mut dyn Write,
) -> Result<Box<dyn SecretStore>, CliError> {
    if options.insecure {
        writeln!(out, "{INSECURE_WARNING}")?;
        return Ok(Box::new(insecure_file(Path::new(path))));
    }
    Ok(qrier_keystore::system(Path::new(path))?)
}

fn init<R: CryptoRng + ?Sized>(
    profile_path: &str,
    secrets_path: &str,
    options: &Options,
    env: &mut Env<'_, R>,
) -> Result<(), CliError> {
    let pin = env.pin(PIN)?;
    let store = secrets(secrets_path, options, env.out)?;
    let node_id = profile::create(
        Path::new(profile_path),
        store.as_ref(),
        options.size(),
        options.slot_params(),
        pin.as_bytes(),
        env.now,
        env.rng,
    )?;
    writeln!(env.out, "node_id {}", hex(node_id.as_bytes()))?;
    Ok(())
}

/// Відкриває профіль за PIN. Обидва профілі відкриваються однаково (ADR-0098); `Nuke` стирає профіль і
/// відкриває новий порожній — зовні це звичайне відкриття.
fn open<R: CryptoRng + ?Sized>(
    profile_path: &str,
    secrets_path: &str,
    options: &Options,
    pin: Zeroizing<String>,
    out: &mut dyn Write,
    now: u64,
    rng: &mut R,
) -> Result<Node, CliError> {
    let store = secrets(secrets_path, options, out)?;
    Ok(profile::open(
        Path::new(profile_path),
        store.as_ref(),
        pin.as_bytes(),
        options.slot_params(),
        NodeParams::new(),
        now,
        rng,
    )?
    .node)
}

fn close(node: Node, now: u64) -> Result<(), CliError> {
    node.into_store().close(now)?;
    Ok(())
}

fn card<R: CryptoRng + ?Sized>(
    profile: &str,
    secrets: &str,
    file: &str,
    options: &Options,
    env: &mut Env<'_, R>,
) -> Result<(), CliError> {
    let mut node = open(
        profile,
        secrets,
        options,
        env.pin(PIN)?,
        env.out,
        env.now,
        env.rng,
    )?;
    let expires_at = env.now + options.days * SECONDS_PER_DAY;
    let card = node.card(env.now, expires_at, env.rng)?;
    let node_id = node.node_id();
    close(node, env.now)?;
    write_new(Path::new(file), &card::encode(&card))?;
    writeln!(env.out, "node_id {}", hex(node_id.as_bytes()))?;
    Ok(())
}

fn write_new(path: &Path, bytes: &[u8]) -> Result<(), CliError> {
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    Ok(())
}

/// Відбиток `node` (Argon2id, близько 0,1 с).
fn compute(node: &NodeId) -> Result<Fingerprint, CliError> {
    fingerprint::compute(node).map_err(|error| CliError::Node(NodeError::Crypto(error)))
}

/// Свій відбиток зі сховища; профіль без нього (створений до 2026-11-25 або тестовий) отримує його тут.
fn stored_or_computed(node: &mut Node) -> Result<Fingerprint, CliError> {
    let own = node.node_id();
    if let Some(bits) = node.store().fingerprint(&own)? {
        return Ok(Fingerprint::from_bits(&bits));
    }
    let words = compute(&own)?;
    node.store_mut().set_fingerprint(&own, &words.to_bits())?;
    Ok(words)
}

fn add_contact<R: CryptoRng + ?Sized>(
    profile: &str,
    secrets: &str,
    file: &str,
    options: &Options,
    env: &mut Env<'_, R>,
) -> Result<(), CliError> {
    // Файл картки — недовірений вхід: суворий розбір (fuzz-ціль `core_card_file`), підпис і строк
    // перевіряє сховище.
    let card = card::decode(&fs::read(file)?).map_err(CliError::Card)?;
    let mut node = open(
        profile,
        secrets,
        options,
        env.pin(PIN)?,
        env.out,
        env.now,
        env.rng,
    )?;
    node.add_contact(&card, env.now)?;
    // Відбиток контакта записується разом із карткою: далі його беруть зі сховища (ADR-0075).
    let words = compute(&card.node_id())?;
    node.store_mut()
        .set_fingerprint(&card.node_id(), &words.to_bits())?;
    if options.mutual {
        let id = card.node_id();
        let mut marks = node.store().contact_marks(&id)?;
        marks.mutual = true;
        node.store_mut().set_contact_marks(&id, marks)?;
    }
    close(node, env.now)?;
    writeln!(env.out, "contact {}", hex(card.node_id().as_bytes()))?;
    Ok(())
}

fn verify<R: CryptoRng + ?Sized>(
    profile: &str,
    secrets: &str,
    peer: &str,
    options: &Options,
    env: &mut Env<'_, R>,
) -> Result<(), CliError> {
    let peer = node_id_of(peer)?;
    let mut node = open(
        profile,
        secrets,
        options,
        env.pin(PIN)?,
        env.out,
        env.now,
        env.rng,
    )?;
    let mut marks = node.store().contact_marks(&peer)?;
    marks.verified = true;
    node.store_mut().set_contact_marks(&peer, marks)?;
    close(node, env.now)?;
    writeln!(env.out, "verified {}", hex(peer.as_bytes()))?;
    Ok(())
}

fn send<R: CryptoRng + ?Sized>(
    profile: &str,
    secrets: &str,
    peer: &str,
    text: &str,
    options: &Options,
    env: &mut Env<'_, R>,
) -> Result<(), CliError> {
    let peer = node_id_of(peer)?;
    let mut node = open(
        profile,
        secrets,
        options,
        env.pin(PIN)?,
        env.out,
        env.now,
        env.rng,
    )?;
    let form = if options.short {
        SenderForm::NodeIdOnly
    } else {
        SenderForm::FullIdentity
    };
    let result = node.send_recorded(&peer, text.as_bytes(), form, env.now, env.rng);
    close(node, env.now)?;
    let sent = result?;
    writeln!(
        env.out,
        "sent {} lamport {}",
        hex(&sent.bundle_id),
        sent.lamport
    )?;
    Ok(())
}

fn inbox<R: CryptoRng + ?Sized>(
    profile: &str,
    secrets: &str,
    options: &Options,
    env: &mut Env<'_, R>,
) -> Result<(), CliError> {
    let node = open(
        profile,
        secrets,
        options,
        env.pin(PIN)?,
        env.out,
        env.now,
        env.rng,
    )?;
    // Повідомлення неприйнятих запитів показує `requests`, а не `inbox` (ADR-0085).
    let mut entries = Vec::new();
    for entry in node.store().inbox(INBOX_LIMIT)? {
        if !node.store().is_request(&entry.peer)? {
            entries.push(entry);
        }
    }
    close(node, env.now)?;
    for entry in entries {
        writeln!(
            env.out,
            "{} {} {} {}",
            hex(entry.peer.as_bytes()),
            entry.lamport,
            entry.sent_at,
            String::from_utf8_lossy(&entry.body)
        )?;
    }
    Ok(())
}

/// Запити від незнайомих (ADR-0085): рядок запиту, далі його повідомлення у форматі `inbox`.
fn requests<R: CryptoRng + ?Sized>(
    profile: &str,
    secrets: &str,
    options: &Options,
    env: &mut Env<'_, R>,
) -> Result<(), CliError> {
    let node = open(
        profile,
        secrets,
        options,
        env.pin(PIN)?,
        env.out,
        env.now,
        env.rng,
    )?;
    let mut lines = Vec::new();
    for request in node.store().requests()? {
        let peer = hex(request.node_id.as_bytes());
        // Відбиток запиту рахується лише тоді, коли людина його відкриває (ADR-0075): тут — лише збережений,
        // а порахувати один можна командою `fingerprint <node_id>`.
        let words = node.store().fingerprint(&request.node_id)?.map_or_else(
            || "-".to_owned(),
            |bits| Fingerprint::from_bits(&bits).to_string(),
        );
        lines.push(format!(
            "request {peer} messages {} first {} last {} fingerprint {words}",
            request.messages, request.first_at, request.last_at,
        ));
        for item in node.store().conversation(&request.node_id, INBOX_LIMIT)? {
            if let qrier_store::InboxItem::Message(entry) = item {
                lines.push(format!(
                    "{peer} {} {} {}",
                    entry.lamport,
                    entry.sent_at,
                    String::from_utf8_lossy(&entry.body)
                ));
            }
        }
    }
    close(node, env.now)?;
    for line in lines {
        writeln!(env.out, "{line}")?;
    }
    Ok(())
}

/// Що зробити із запитом.
#[derive(Clone, Copy)]
enum Decision {
    Accept,
    Decline,
    /// Видалити контакт (ADR-0105).
    Delete,
}

/// Приймає або відхиляє запит, або видаляє контакт тією самою логікою ядра, що й вікно
/// (`Node::accept_request`, `Node::decline_request`, `Node::delete_contact`).
fn decide<R: CryptoRng + ?Sized>(
    profile: &str,
    secrets: &str,
    peer: &str,
    decision: Decision,
    options: &Options,
    env: &mut Env<'_, R>,
) -> Result<(), CliError> {
    let peer = node_id_of(peer)?;
    let mut node = open(
        profile,
        secrets,
        options,
        env.pin(PIN)?,
        env.out,
        env.now,
        env.rng,
    )?;
    let result = match decision {
        Decision::Accept => node.accept_request(&peer, env.now),
        Decision::Decline => node.decline_request(&peer, env.now),
        Decision::Delete => node.delete_contact(&peer),
    };
    close(node, env.now)?;
    result?;
    let word = match decision {
        Decision::Accept => "accepted",
        Decision::Decline => "declined",
        Decision::Delete => "deleted",
    };
    writeln!(env.out, "{word} {}", hex(peer.as_bytes()))?;
    Ok(())
}

/// Змінює PIN самого профілю (`--own`, ADR-0101), замінює другий профіль (`--second-profile`) або записує PIN
/// стирання (`--nuke`) з профілю, який відкриває поточний PIN (ADR-0098): зі вводу поточний PIN, потім новий.
fn pin<R: CryptoRng + ?Sized>(
    profile_path: &str,
    secrets_path: &str,
    options: &Options,
    env: &mut Env<'_, R>,
) -> Result<(), CliError> {
    if options.own == options.slot.is_some() {
        return Err(CliError::Usage(
            "pin: потрібне рівно одне з --own, --second-profile, --nuke".into(),
        ));
    }
    let current = env.pin(PIN)?;
    let new = env.pin("Новий PIN: ")?;
    let store = secrets(secrets_path, options, env.out)?;
    let Some(kind) = options.slot else {
        profile::change_pin(
            Path::new(profile_path),
            store.as_ref(),
            None,
            current.as_bytes(),
            new.as_bytes(),
            env.rng,
        )?;
        writeln!(env.out, "pin own")?;
        return Ok(());
    };
    let action = match kind {
        SlotKind::Profile => profile::replace_other,
        SlotKind::Nuke => profile::set_nuke,
    };
    action(
        Path::new(profile_path),
        store.as_ref(),
        None,
        current.as_bytes(),
        new.as_bytes(),
        env.rng,
    )?;
    writeln!(env.out, "pin {kind:?}")?;
    Ok(())
}

fn wipe<R: CryptoRng + ?Sized>(
    profile_path: &str,
    secrets_path: &str,
    options: &Options,
    env: &mut Env<'_, R>,
) -> Result<(), CliError> {
    let store = secrets(secrets_path, options, env.out)?;
    profile::wipe(Path::new(profile_path), store.as_ref(), env.rng)?;
    writeln!(env.out, "wiped")?;
    Ok(())
}

/// Вузол на LAN-транспорті через `qrier-core` (команда `run`, рішення власника 2026-11-10). Вузол працює
/// в окремому потоці з власним рантаймом; цей потік читає зі вводу команди `send <node_id> <текст>`,
/// доки ввід не закінчиться. Далі вузол працює до `--seconds`, а без нього зупиняється. Події
/// друкуються рядками: `seen`, `gone`, `meeting … received N acked N`, `received`, `delivered`,
/// `sent`.
fn run_node<R, N>(
    profile: &str,
    secrets: &str,
    options: &Options,
    env: &mut Env<'_, R>,
    node_rng: N,
) -> Result<(), CliError>
where
    R: CryptoRng + ?Sized,
    N: CryptoRng + Send + 'static,
{
    let node = open(
        profile,
        secrets,
        options,
        env.pin(PIN)?,
        env.out,
        env.now,
        env.rng,
    )?;
    let presence = if options.passive {
        Presence::Passive
    } else {
        Presence::Announce
    };
    let config = RunConfig {
        presence,
        remeet: core::time::Duration::from_secs(options.remeet),
        min_remeet_high: qrier_core::run::MIN_REMEET_HIGH,
        min_remeet_low: qrier_core::run::MIN_REMEET_LOW,
        run_for: options.seconds.map(core::time::Duration::from_secs),
        started_unix: env.now,
    };
    let (lines, printed) = std::sync::mpsc::channel::<String>();
    let (sender_out, sender_in) = std::sync::mpsc::channel();
    let finite = options.seconds.is_some();
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_io()
        .enable_time()
        .build()?;
    let result = std::thread::scope(|scope| -> Result<Option<Node>, CliError> {
        let worker = scope.spawn(move || {
            runtime.block_on(async move {
                let transport =
                    match LanTransport::new(presence, qrier_transport_lan::Limits::default()) {
                        Ok(transport) => transport,
                        Err(error) => return (None, Err(CliError::from(error))),
                    };
                let transports: Vec<Box<dyn DynTransport>> = vec![Box::new(transport)];
                let (core, mut events) = Core::spawn(node, transports, config, node_rng);
                let _ = sender_out.send(core.commands());
                let mut join = Box::pin(core.join());
                loop {
                    tokio::select! {
                        Some(event) = events.recv() => {
                            let _ = lines.send(describe(&event));
                        }
                        (node, result) = &mut join => {
                            while let Ok(event) = events.try_recv() {
                                let _ = lines.send(describe(&event));
                            }
                            return (node, result.map_err(CliError::from));
                        }
                    }
                }
            })
        });
        let commands = sender_in.recv().ok();
        // Команди зі вводу, доки він не закінчиться. Ввід читає окремий потік, тож події друкуються, щойно
        // прийшли, а не лише між командами (за цим часом just lan-test міряє доставку).
        let (typed, lines_in) = std::sync::mpsc::channel::<String>();
        let input = &mut *env.input;
        scope.spawn(move || {
            let mut line = String::new();
            loop {
                line.clear();
                match input.read_line(&mut line) {
                    Ok(0) | Err(_) => break,
                    Ok(_) => {
                        if typed.send(line.clone()).is_err() {
                            break;
                        }
                    }
                }
            }
        });
        loop {
            while let Ok(text) = printed.try_recv() {
                writeln!(env.out, "{text}")?;
            }
            let line = match lines_in.recv_timeout(core::time::Duration::from_millis(100)) {
                Ok(line) => line,
                Err(std::sync::mpsc::RecvTimeoutError::Timeout) => continue,
                Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => break,
            };
            let Some(commands) = &commands else { break };
            match parse_send(line.trim_end()) {
                Some(Ok((to, text))) => {
                    let (reply, answer) = tokio::sync::oneshot::channel();
                    if commands
                        .blocking_send(Command::Send {
                            to,
                            text: text.into_bytes(),
                            reply,
                        })
                        .is_err()
                    {
                        break;
                    }
                    match answer.blocking_recv() {
                        Ok(Ok(sent)) => writeln!(
                            env.out,
                            "sent {} lamport {}",
                            hex(&sent.bundle_id),
                            sent.lamport
                        )?,
                        Ok(Err(error)) => writeln!(env.out, "send failed: {error}")?,
                        Err(_) => break,
                    }
                }
                Some(Err(error)) => writeln!(env.out, "{error}")?,
                None => {}
            }
        }
        if !finite && let Some(commands) = &commands {
            let _ = commands.blocking_send(Command::Stop);
        }
        drop(commands);
        // Ввід скінчився, а вузол ще працює до кінця строку: його події друкуються, щойно прийшли.
        for text in &printed {
            writeln!(env.out, "{text}")?;
        }
        let (node, result) = worker
            .join()
            .map_err(|_| CliError::BadInput("завдання вузла впало"))?;
        while let Ok(text) = printed.try_recv() {
            writeln!(env.out, "{text}")?;
        }
        result?;
        Ok(node)
    });
    if let Some(node) = result? {
        let elapsed = options.seconds.unwrap_or(0);
        close(node, env.now + elapsed)?;
    }
    Ok(())
}

/// Рядок `send <node_id> <текст>`; порожній рядок — `None`.
fn parse_send(line: &str) -> Option<Result<(NodeId, String), CliError>> {
    if line.trim().is_empty() {
        return None;
    }
    let mut parts = line.splitn(3, ' ');
    Some(match (parts.next(), parts.next(), parts.next()) {
        (Some("send"), Some(peer), Some(text)) => node_id_of(peer).map(|id| (id, text.to_owned())),
        _ => Err(CliError::BadInput("команда: send <node_id> <текст>")),
    })
}

/// Подія ядра рядком виводу.
fn describe(event: &CoreEvent) -> String {
    match event {
        CoreEvent::PeerSeen { ephemeral, .. } => format!("seen {}", hex(ephemeral)),
        CoreEvent::PeerGone { ephemeral, .. } => format!("gone {}", hex(ephemeral)),
        CoreEvent::PeerOutside { ephemeral, .. } => format!("outside {}", hex(ephemeral)),
        CoreEvent::MeetingFinished {
            peer,
            role,
            outcome,
            received,
            acked,
            ..
        } => format!(
            "meeting {} {role:?} outcome {outcome:?} received {received} acked {acked}",
            hex(peer)
        ),
        CoreEvent::MessageReceived { from, .. } => format!("received {}", hex(from.as_bytes())),
        CoreEvent::Delivered { bundle_id } => format!("delivered {}", hex(bundle_id)),
        CoreEvent::ConnectFailed {
            ephemeral, reason, ..
        } => {
            format!("connect {} failed {reason:?}", hex(ephemeral))
        }
        CoreEvent::PeerWaiting {
            ephemeral, reason, ..
        } => format!("waiting {} {reason:?}", hex(ephemeral)),
        CoreEvent::LargeDeferred { count } => format!("large deferred {count}"),
        CoreEvent::HandedOver { bundle_ids } => ids_line("handed", bundle_ids),
        CoreEvent::Expired { bundle_ids } => ids_line("expired", bundle_ids),
        CoreEvent::StorageWarning { percent } => format!("storage {percent}%"),
        CoreEvent::SpentCardTried { cards } => format!("spent card tried {cards}"),
    }
}

fn ids_line(word: &str, ids: &[[u8; 32]]) -> String {
    let ids: Vec<String> = ids.iter().map(|id| hex(id)).collect();
    format!("{word} {}", ids.join(" "))
}

/// Два профілі в одному процесі, з'єднані `tokio::io::duplex`: доставка без радіо.
fn meet<R: CryptoRng + Send + ?Sized>(
    a: [&String; 2],
    b: [&String; 2],
    options: &Options,
    env: &mut Env<'_, R>,
) -> Result<(), CliError> {
    let mut node_a = open(
        a[0],
        a[1],
        options,
        env.pin("PIN A: ")?,
        env.out,
        env.now,
        env.rng,
    )?;
    let mut node_b = open(
        b[0],
        b[1],
        options,
        env.pin("PIN B: ")?,
        env.out,
        env.now,
        env.second_rng,
    )?;
    let label_a = node_a.ephemeral_id(env.now, env.rng);
    let label_b = node_b.ephemeral_id(env.now, env.second_rng);
    let config = |role, peer| PipeConfig {
        role,
        class: LinkClass::High,
        peer,
        now: env.now,
        transport_id: 0,
    };
    let (config_a, config_b) = (
        config(Role::Initiator, label_b),
        config(Role::Responder, label_a),
    );
    // Кожен вузол іде у власному потоці з власним рантаймом, як на окремому пристрої: довга синхронна
    // робота одного вузла (KEM, транзакції) не зупиняє лінк іншого й не дає йому хибного простою.
    let (side_a, side_b) = tokio::io::duplex(64 * 1024);
    let (rng_a, rng_b) = (&mut *env.rng, &mut *env.second_rng);
    let (report_a, report_b) = std::thread::scope(|scope| {
        let left = scope.spawn(|| meet_one(&mut node_a, side_a, config_a, rng_a));
        let right = scope.spawn(|| meet_one(&mut node_b, side_b, config_b, rng_b));
        (left.join(), right.join())
    });
    let (node_id_a, node_id_b) = (node_a.node_id(), node_b.node_id());
    close(node_a, env.now)?;
    close(node_b, env.now)?;
    for (name, node_id, report) in [("A", node_id_a, report_a), ("B", node_id_b, report_b)] {
        let report = report.map_err(|_| CliError::BadInput("зустріч не завершилася"))??;
        write_report(env.out, name, &node_id, &report)?;
    }
    Ok(())
}

fn meet_one<R: CryptoRng + Send + ?Sized>(
    node: &mut Node,
    stream: tokio::io::DuplexStream,
    config: PipeConfig,
    rng: &mut R,
) -> Result<MeetingReport, CliError> {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()?;
    Ok(runtime.block_on(run_meeting(node, stream, config, rng))?)
}

fn write_report(
    out: &mut dyn Write,
    name: &str,
    node_id: &NodeId,
    report: &MeetingReport,
) -> Result<(), CliError> {
    writeln!(
        out,
        "{name} {} outcome {:?} received {} acked {} sent_bytes {}",
        hex(node_id.as_bytes()),
        report.outcome,
        report.received.len(),
        report.own_acked.len(),
        report.stats.sent(),
    )?;
    Ok(())
}

/// Байти малими шістнадцятковими цифрами.
#[must_use]
pub fn hex(bytes: &[u8]) -> String {
    use fmt::Write as _;
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        let _ = write!(out, "{byte:02x}");
    }
    out
}

fn node_id_of(text: &str) -> Result<NodeId, CliError> {
    let bytes = text.as_bytes();
    if bytes.len() != 64 {
        return Err(CliError::BadInput("node_id: 64 шістнадцяткові цифри"));
    }
    let mut out = [0u8; 32];
    for (index, [high, low]) in bytes.as_chunks::<2>().0.iter().enumerate() {
        let digit = |byte: u8| (byte as char).to_digit(16);
        match (digit(*high), digit(*low)) {
            (Some(high), Some(low)) => out[index] = (high * 16 + low) as u8,
            _ => return Err(CliError::BadInput("node_id: 64 шістнадцяткові цифри")),
        }
    }
    Ok(NodeId::from_bytes(out))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hex_round_trips_and_refuses_bad_digits() {
        let bytes: Vec<u8> = (0..32).map(|byte| byte * 7).collect();
        let text = hex(&bytes);
        assert_eq!(text.len(), 64);
        assert_eq!(node_id_of(&text).unwrap().as_bytes()[..], bytes[..]);
        assert_eq!(&hex(&[0x0a, 0xf0])[..], "0af0");
        assert!(node_id_of(&text[..62]).is_err());
        let mut bad = text.clone();
        bad.replace_range(0..1, "g");
        assert!(node_id_of(&bad).is_err());
        assert_eq!(
            node_id_of(&text.to_uppercase()).unwrap().as_bytes()[..],
            bytes[..]
        );
    }

    #[test]
    fn pin_is_one_line_of_at_least_six_characters() {
        let mut input: &[u8] = b"123456\r\nabcdef\n12345\n";
        assert_eq!(read_pin(&mut input).unwrap().as_str(), "123456");
        assert_eq!(read_pin(&mut input).unwrap().as_str(), "abcdef");
        assert!(matches!(read_pin(&mut input), Err(CliError::Pin)));
        assert!(
            matches!(read_pin(&mut input), Err(CliError::Pin)),
            "кінець вводу"
        );
        let mut cyrillic: &[u8] = "пінкод\n".as_bytes();
        assert_eq!(read_pin(&mut cyrillic).unwrap().as_str(), "пінкод");
    }

    #[test]
    fn options_are_parsed_and_unknown_ones_refused() {
        let args: Vec<String> = [
            "a", "--size", "512", "b", "--days", "7", "--short", "--mutual", "--nuke",
        ]
        .map(String::from)
        .into();
        let options = Options::parse(&args).unwrap();
        assert_eq!(options.positional, ["a", "b"]);
        assert_eq!(options.size, ProfileSize::M512);
        assert_eq!(options.days, 7);
        assert!(options.short && options.mutual && !options.insecure);
        assert_eq!(options.slot, Some(SlotKind::Nuke));
        for bad in [
            &["--size", "300"][..],
            &["--days", "0"],
            &["--days"],
            &["--what"],
        ] {
            let args: Vec<String> = bad.iter().map(|arg| arg.to_string()).collect();
            assert!(
                matches!(Options::parse(&args), Err(CliError::Usage(_))),
                "{bad:?}"
            );
        }
        let defaults = Options::parse(&[]).unwrap();
        assert_eq!(
            (defaults.size, defaults.days, defaults.short),
            (ProfileSize::M256, 30, false)
        );
    }

    #[test]
    fn send_lines_are_parsed() {
        let id = hex(&[0x11; 32]);
        let (to, text) = parse_send(&format!("send {id} привіт, світ"))
            .unwrap()
            .unwrap();
        assert_eq!(to.as_bytes(), &[0x11; 32]);
        assert_eq!(text, "привіт, світ");
        assert!(parse_send("   ").is_none());
        assert!(matches!(
            parse_send("say hi"),
            Some(Err(CliError::BadInput(_)))
        ));
        assert!(matches!(parse_send("send nothex text"), Some(Err(_))));
    }
}
