//! Команди headless-вузла. Розбір аргументів власний, щоб не додавати залежність (план §6.3). PIN
//! читається зі стандартного вводу, по рядку на профіль, а не з аргументів: аргументи видно в списку
//! процесів.
//!
//! ```text
//! qrier-cli init <профіль> <секрети> [--size 256|512|1024|2048|4096]
//! qrier-cli card <профіль> <секрети> <файл картки> [--days N]
//! qrier-cli add-contact <профіль> <секрети> <файл картки>
//! qrier-cli send <профіль> <секрети> <node_id> <текст> [--short]
//! qrier-cli inbox <профіль> <секрети>
//! qrier-cli meet <профіль A> <секрети A> <профіль B> <секрети B>
//! ```
//!
//! **Файл секретів** лежить поза каталогом профілю й містить pepper (32 байти) і власний ключ тегів
//! першого контакту (32 байти). Це тимчасова заміна keystore ОС для етапу 0 (ADR-0061): pepper поруч із
//! профілем знецінив би його.

use core::fmt;

use std::fs;
use std::io::{self, BufRead, Write};
use std::path::{Path, PathBuf};

use qrier_crypto::{
    CryptoError, NodeId, PowParams, PreKeyBundle, ProfileKey, SenderForm, SlotFile, SlotKind,
    SlotParams, TagKey,
};
use qrier_store::{Limits, ProfileDir, ProfileSize, Store, StoreError};
use qrier_sync::{LinkClass, Role};
use rand_core::CryptoRng;
use zeroize::Zeroizing;

use qrier_transport::{Presence, TransportError};
use qrier_transport_lan::LanTransport;

use qrier_core::NodeError;
use qrier_core::node::{MeetingReport, Node, NodeParams, provision};
use qrier_core::pipe::{PipeConfig, run_meeting};
use qrier_core::run::{self as lan, LanConfig, RunError};

/// Найменша довжина PIN (`docs/plan-core.md`, вимога 3; ADR-0013).
pub const MIN_PIN_LEN: usize = 6;
/// Довжина файлу секретів: pepper і ключ тегів першого контакту.
pub const SECRETS_LEN: usize = 64;
/// Строк дії картки за замовчуванням, діб.
pub const CARD_DAYS: u64 = 30;
/// Найбільша кількість записів, які показує `inbox`.
pub const INBOX_LIMIT: u32 = 1_000;

/// Доказ роботи потрібен лише каналам, а на етапі 0 їх немає (ADR-0011): значення не діють.
const POW: PowParams = PowParams {
    mem_kib: 8,
    iterations: 1,
    difficulty_bits: 4,
};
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
            RunError::Io(error) => Self::Io(error),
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

/// Що команда отримує ззовні: час, випадковість і потоки. Дві випадковості, бо `meet` веде два вузли.
pub struct Env<'a, R: CryptoRng + ?Sized> {
    /// Поточний час Unix, секунди.
    pub now: u64,
    /// Випадковість першого вузла.
    pub rng: &'a mut R,
    /// Випадковість другого вузла в `meet`.
    pub second_rng: &'a mut R,
    /// Стандартний ввід: PIN.
    pub input: &'a mut dyn BufRead,
    /// Стандартний вивід.
    pub out: &'a mut dyn Write,
}

/// Виконує команду.
///
/// # Помилки
///
/// [`CliError`].
pub fn run<R: CryptoRng + Send + ?Sized>(
    args: &[String],
    env: &mut Env<'_, R>,
) -> Result<(), CliError> {
    let (command, rest) = args.split_first().ok_or_else(|| CliError::Usage(usage()))?;
    let options = Options::parse(rest)?;
    match (command.as_str(), options.positional.as_slice()) {
        ("init", [profile, secrets]) => init(profile, secrets, &options, env),
        ("card", [profile, secrets, file]) => card(profile, secrets, file, &options, env),
        ("add-contact", [profile, secrets, file]) => add_contact(profile, secrets, file, env),
        ("send", [profile, secrets, peer, text]) => {
            send(profile, secrets, peer, text, &options, env)
        }
        ("inbox", [profile, secrets]) => inbox(profile, secrets, env),
        ("lan", [profile, secrets]) => lan_node(profile, secrets, &options, env),
        ("meet", [profile_a, secrets_a, profile_b, secrets_b]) => {
            meet([profile_a, secrets_a], [profile_b, secrets_b], env)
        }
        _ => Err(CliError::Usage(usage())),
    }
}

/// Довідка.
#[must_use]
pub fn usage() -> String {
    [
        "використання:",
        "  qrier-cli init <профіль> <секрети> [--size 256|512|1024|2048|4096]",
        "  qrier-cli card <профіль> <секрети> <файл картки> [--days N]",
        "  qrier-cli add-contact <профіль> <секрети> <файл картки>",
        "  qrier-cli send <профіль> <секрети> <node_id> <текст> [--short]",
        "  qrier-cli inbox <профіль> <секрети>",
        "  qrier-cli meet <профіль A> <секрети A> <профіль B> <секрети B>",
        "  qrier-cli lan <профіль> <секрети> [--passive] [--seconds N] [--remeet N]",
        "PIN читається зі стандартного вводу, по рядку на профіль.",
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

    fn parse(args: &[String]) -> Result<Self, CliError> {
        let mut options = Self {
            positional: Vec::new(),
            size: ProfileSize::M256,
            days: CARD_DAYS,
            short: false,
            passive: false,
            seconds: None,
            remeet: lan::REMEET.as_secs(),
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
                "--seconds" => {
                    options.seconds =
                        Some(positive(next_value(&mut args, "--seconds")?, "--seconds")?)
                }
                "--remeet" => {
                    options.remeet = positive(next_value(&mut args, "--remeet")?, "--remeet")?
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

/// Pepper і ключ тегів першого контакту.
struct Secrets {
    pepper: Zeroizing<[u8; 32]>,
    first_contact: TagKey,
}

impl Secrets {
    fn read(path: &Path) -> Result<Self, CliError> {
        let bytes = Zeroizing::new(fs::read(path)?);
        if bytes.len() != SECRETS_LEN {
            return Err(CliError::BadInput("файл секретів"));
        }
        let mut pepper = Zeroizing::new([0; 32]);
        pepper.copy_from_slice(&bytes[..32]);
        let mut key = Zeroizing::new([0; 32]);
        key.copy_from_slice(&bytes[32..]);
        Ok(Self {
            pepper,
            first_contact: TagKey::from_bytes(&key),
        })
    }

    /// Новий файл; наявний не перезаписується. На Unix доступ лише власнику.
    fn write(&self, path: &Path) -> Result<(), CliError> {
        let mut bytes = Zeroizing::new([0u8; SECRETS_LEN]);
        bytes[..32].copy_from_slice(&*self.pepper);
        bytes[32..].copy_from_slice(self.first_contact.as_bytes());
        let mut options = fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut file = options.open(path)?;
        file.write_all(&*bytes)?;
        file.sync_all()?;
        Ok(())
    }
}

fn init<R: CryptoRng + ?Sized>(
    profile: &str,
    secrets_path: &str,
    options: &Options,
    env: &mut Env<'_, R>,
) -> Result<(), CliError> {
    let pin = read_pin(env.input)?;
    let mut pepper = Zeroizing::new([0u8; 32]);
    env.rng.fill_bytes(&mut *pepper);
    let (slots, session) =
        SlotFile::create(pin.as_bytes(), &pepper, options.slot_params(), env.rng)?;
    let path = PathBuf::from(profile);
    let dir = create_dir(&path, &slots, session.profile_key(), options, env.rng)?;
    let mut store = dir.open_store(session.profile_key(), Limits::default(), env.now)?;
    let first_contact = provision(&mut store, env.rng)?;
    let node_id = store.identity()?.ok_or(NodeError::NoIdentity)?.node_id();
    store.close(env.now)?;
    // Секрети пишуться останніми: без них профіль не відкривається, і невдалий `init` видно одразу.
    Secrets {
        pepper,
        first_contact,
    }
    .write(Path::new(secrets_path))?;
    writeln!(env.out, "node_id {}", hex(node_id.as_bytes()))?;
    Ok(())
}

#[cfg(not(feature = "test-support"))]
fn create_dir<R: CryptoRng + ?Sized>(
    path: &Path,
    slots: &SlotFile,
    key: &ProfileKey,
    options: &Options,
    rng: &mut R,
) -> Result<ProfileDir, CliError> {
    Ok(ProfileDir::create(path, key, options.size, slots, rng)?)
}

#[cfg(feature = "test-support")]
fn create_dir<R: CryptoRng + ?Sized>(
    path: &Path,
    slots: &SlotFile,
    key: &ProfileKey,
    options: &Options,
    rng: &mut R,
) -> Result<ProfileDir, CliError> {
    match options.test {
        Some(test) => {
            let dir = ProfileDir::create_raw(path, key.as_bytes(), test.file_len, rng)?;
            dir.write_slots(slots, rng)?;
            Ok(dir)
        }
        None => Ok(ProfileDir::create(path, key, options.size, slots, rng)?),
    }
}

/// Відкриває профіль за PIN зі вводу. `Duress` відкривається так само, як `Normal`: зовні вони не
/// відрізняються. Інших записів на етапі 0 команди не створюють.
fn open<R: CryptoRng + ?Sized>(
    profile: &str,
    secrets_path: &str,
    input: &mut dyn BufRead,
    now: u64,
    rng: &mut R,
) -> Result<Node, CliError> {
    let pin = read_pin(input)?;
    let secrets = Secrets::read(Path::new(secrets_path))?;
    let dir = ProfileDir::open(Path::new(profile), rng)?;
    let slots = dir.read_slots()?;
    let session = slots
        .unlock(pin.as_bytes(), &secrets.pepper)
        .map_err(|_| CliError::WrongPin)?;
    if !matches!(session.kind(), SlotKind::Normal | SlotKind::Duress) {
        return Err(CliError::WrongPin);
    }
    let store = dir.open_store(session.profile_key(), Limits::default(), now)?;
    Ok(Node::new(
        store,
        secrets.first_contact,
        NodeParams::new(POW),
        now,
        rng,
    )?)
}

fn close(node: Node, now: u64) -> Result<(), CliError> {
    let store: Store = node.into_store();
    store.close(now)?;
    Ok(())
}

fn card<R: CryptoRng + ?Sized>(
    profile: &str,
    secrets: &str,
    file: &str,
    options: &Options,
    env: &mut Env<'_, R>,
) -> Result<(), CliError> {
    let node = open(profile, secrets, env.input, env.now, env.rng)?;
    let expires_at = env.now + options.days * SECONDS_PER_DAY;
    let card = node.card(expires_at, env.rng)?;
    let node_id = node.node_id();
    close(node, env.now)?;
    write_new(Path::new(file), &card.to_bytes())?;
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

fn add_contact<R: CryptoRng + ?Sized>(
    profile: &str,
    secrets: &str,
    file: &str,
    env: &mut Env<'_, R>,
) -> Result<(), CliError> {
    // Розбір картки фаззований у `qrier-crypto`, а підпис і строк перевіряє сховище.
    let card = PreKeyBundle::from_bytes(&fs::read(file)?)
        .map_err(|_| CliError::BadInput("файл картки"))?;
    let mut node = open(profile, secrets, env.input, env.now, env.rng)?;
    node.add_contact(&card, env.now)?;
    close(node, env.now)?;
    writeln!(env.out, "contact {}", hex(card.node_id().as_bytes()))?;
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
    let mut node = open(profile, secrets, env.input, env.now, env.rng)?;
    let form = if options.short {
        SenderForm::NodeIdOnly
    } else {
        SenderForm::FullIdentity
    };
    let result = node.send(&peer, text.as_bytes(), form, env.now, env.rng);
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
    env: &mut Env<'_, R>,
) -> Result<(), CliError> {
    let node = open(profile, secrets, env.input, env.now, env.rng)?;
    let entries = node.store().inbox(INBOX_LIMIT)?;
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

/// Два профілі в одному процесі, з'єднані `tokio::io::duplex`: доставка без радіо.
fn meet<R: CryptoRng + Send + ?Sized>(
    a: [&String; 2],
    b: [&String; 2],
    env: &mut Env<'_, R>,
) -> Result<(), CliError> {
    let mut node_a = open(a[0], a[1], env.input, env.now, env.rng)?;
    let mut node_b = open(b[0], b[1], env.input, env.now, env.second_rng)?;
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

/// Вузол у LAN (mDNS + TCP, ADR-0069): анонс або пасивний режим, зустрічі з усіма знайденими, доки
/// не мине `--seconds`. Кожна зустріч — рядок `meeting <мітка> <роль> outcome … received … acked …`.
fn lan_node<R: CryptoRng + ?Sized>(
    profile: &str,
    secrets: &str,
    options: &Options,
    env: &mut Env<'_, R>,
) -> Result<(), CliError> {
    let mut node = open(profile, secrets, env.input, env.now, env.rng)?;
    let presence = if options.passive {
        Presence::Passive
    } else {
        Presence::Announce
    };
    let config = LanConfig {
        presence,
        remeet: core::time::Duration::from_secs(options.remeet),
        run_for: options.seconds.map(core::time::Duration::from_secs),
        started_unix: env.now,
    };
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_io()
        .enable_time()
        .build()?;
    let result = runtime.block_on(async {
        let mut transport = LanTransport::new(presence, qrier_transport_lan::Limits::default())?;
        lan::serve(&mut node, &mut transport, config, env.out, env.rng).await
    });
    let elapsed = options.seconds.unwrap_or(0);
    close(node, env.now + elapsed)?;
    Ok(result?)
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
        let args: Vec<String> = ["a", "--size", "512", "b", "--days", "7", "--short"]
            .map(String::from)
            .into();
        let options = Options::parse(&args).unwrap();
        assert_eq!(options.positional, ["a", "b"]);
        assert_eq!(options.size, ProfileSize::M512);
        assert_eq!(options.days, 7);
        assert!(options.short);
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
}
