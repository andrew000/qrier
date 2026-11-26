//! Секрети, які купа Rust звільняє незатертими, на рівні `qrier-core` (рішення власника 2026-11-17,
//! частина В): аллокатор-свідок (`tests/support/witness.rs`) на всьому життєвому циклі профілю.
//!
//! Як це працює. Свідок шукає в кожному звільненому блоці «відбитки» секретів — 16-байтові вікна їхніх
//! значень. Значень секретів наперед не знає ніхто, тож цикл проходить двічі з тими самими потоками
//! випадковості (`TestRng` із сталими назвами):
//! 1. **Запис.** Цикл без перевірки; тест збирає значення секретів там, де вони доступні ззовні: PIN і
//!    тексти — свої; pepper і ключ першого контакту — через `SecretStore`, що записує збережене; ключі
//!    профілю — розблокуванням слотів тим самим PIN і pepper; seed ідентичностей, пул pre-key і стан
//!    сесій — зі сховища (`secret_snapshot`, `identity`).
//! 2. **Перевірка.** Ті самі кроки, тепер із відбитками всіх зібраних секретів. Кожен звільнений блок з
//!    відбитком — знахідка: мітка секрету, крок і стек виклику, що звільнив блок. Після блокування й
//!    після знищення в живій купі не має лишатися жодного секрету профілю.
//!
//! Повторюваність перевіряється: стан сесій і пул другого проходу мають збігатися з першим; інакше
//! відбитки описували б інші ключі, і тест падає.
//!
//! Чого тест не бачить: стек і регістри, пам'ять C (SQLCipher, OpenSSL), ключі повідомлень (виводяться
//! з ланцюгових ключів і назовні недоступні; ланцюгові ключі — частина стану сесій), проміжні ключі Argon2
//! і похідні ключі ідентичності (видно лише їхній seed).

mod common;

#[path = "../../../tests/support/witness.rs"]
mod witness;

use std::path::Path;
use std::sync::Mutex;
use std::time::Duration;

use common::{NOW, POW, Party, STREAM, TempDir, TestRng, meet_recorded, party};
use qrier_core::api::Core;
use qrier_core::card;
use qrier_core::profile::{self, Size};
use qrier_core::run::RunConfig;
use qrier_core::{NodeParams, Presence, Zeroizing};
use qrier_crypto::kdf::derive_key;
use qrier_crypto::pin_slots::MIN_MEM_KIB;
use qrier_crypto::{SenderForm, SlotParams};
use qrier_keystore::{FileStore, KeystoreError, Kind, SecretStore, Secrets, insecure_file};
use qrier_store::ProfileDir;

#[global_allocator]
static ALLOC: witness::Witness = witness::Witness::new(None);

const FILE_LEN: u64 = 4 * 1024 * 1024;
const FAST: SlotParams = SlotParams {
    mem_kib: MIN_MEM_KIB,
    iterations: 1,
    parallelism: 1,
};

/// PIN довгі й незвичні: випадково в купі вони не трапляються, а 16-байтові вікна мають ≥ 8 різних цифр.
const PIN: &str = "58392017461583920174";
const SECOND_PIN: &str = "90817263544536271809";
/// Тексти повідомлень: по одному на кожен шлях (контакт туди й назад, два запити).
const TEXTS: [&[u8]; 4] = [
    b"witness text one: 7f3a9c2e1b5d8064",
    b"witness text two: c41e9a07b3f52d86",
    b"witness text three: 2b8e6f1d9c0a7354",
    b"witness text four: e5093d7a1f6c8b42",
];
/// Контекст KDF ключа першого контакту обох профілів (`qrier-core`, `profile.rs`, ADR-0098).
const CONTEXT_FIRST_CONTACT: &str = "qrier 2026-11-19 first-contact tag key v2";

// Мітки секретів.
const L_PIN: u16 = 0;
const L_SECOND_PIN: u16 = 1;
const L_PEPPER: u16 = 2;
const L_FIRST_CONTACT: u16 = 3;
const L_PROFILE_KEY: u16 = 4;
const L_SECOND_PROFILE_KEY: u16 = 5;
const L_SECOND_FIRST_CONTACT: u16 = 6;
const L_IDENTITY: u16 = 7;
const L_SECOND_IDENTITY: u16 = 8;
const L_POOL: u16 = 9;
const L_SESSIONS: u16 = 10;
const L_TEXT: u16 = 11;
const L_TAG_KEYS: u16 = 12;
/// Публічні дані: картки й байти зустрічей. Секретне вікно, що збігається з ними, знахідкою не є.
const L_PUBLIC: u16 = 13;
const LABELS: [&str; 14] = [
    "PIN",
    "PIN другого профілю",
    "pepper",
    "ключ першого контакту",
    "ключ профілю",
    "ключ другого профілю",
    "ключ першого контакту другого профілю",
    "seed ідентичності",
    "seed ідентичності другого профілю",
    "seed pre-key",
    "ключі сесій (ratchet)",
    "текст повідомлення",
    "ключі тегів сесій",
    "публічні дані",
];
/// Секрети профілю A, яких після блокування не має бути ніде в купі. Інші вузли тесту ще живі й законно
/// тримають частину секретів A: ключі сесій і тексти (спільні з співрозмовником) і ключ тегів першого
/// контакту (він у картці A, яку мають B, C і D). Їх перевірено лише в кінці.
const OWN: [u16; 6] = [
    L_PIN,
    L_SECOND_PIN,
    L_PEPPER,
    L_PROFILE_KEY,
    L_SECOND_PROFILE_KEY,
    L_IDENTITY,
];

const STEPS: [&str; 13] = [
    "—",
    "створення профілю",
    "заміна другого профілю",
    "розблокування",
    "експорт картки",
    "додавання картки",
    "надсилання",
    "зустріч і отримання",
    "запити",
    "прийняття й відхилення",
    "блокування",
    "розблокування другого профілю",
    "знищення",
];

/// Зібрані значення секретів: мітка й байти. `Zeroizing`, щоб власні копії тесту не ставали знахідками.
type Collected = Vec<(u16, Zeroizing<Vec<u8>>)>;

/// `SecretStore` над файлом, що запам'ятовує збережені секрети.
struct Recording {
    file: FileStore,
    saved: Mutex<Option<Zeroizing<Vec<u8>>>>,
}

impl SecretStore for Recording {
    fn kind(&self) -> Kind {
        self.file.kind()
    }
    fn load(&self) -> Result<Secrets, KeystoreError> {
        self.file.load()
    }
    fn save(&self, secrets: &Secrets) -> Result<(), KeystoreError> {
        witness::quiet(|| {
            let mut bytes = Zeroizing::new(Vec::with_capacity(64));
            bytes.extend_from_slice(secrets.pepper());
            bytes.extend_from_slice(secrets.first_contact());
            *self.saved.lock().unwrap() = Some(bytes);
        });
        self.file.save(secrets)
    }
    fn destroy(&self) -> Result<(), KeystoreError> {
        self.file.destroy()
    }
}

fn config() -> RunConfig {
    RunConfig {
        presence: Presence::Passive,
        remeet: Duration::from_secs(900),
        min_remeet_high: Duration::from_secs(30),
        min_remeet_low: Duration::from_secs(30),
        run_for: None,
        started_unix: NOW,
    }
}

fn add(collected: &mut Collected, label: u16, bytes: &[u8]) {
    witness::quiet(|| collected.push((label, Zeroizing::new(bytes.to_vec()))));
}

/// Читач серіалізованого стану `qrier-crypto` (`Session::to_bytes`, `PreKeyPool::to_bytes`).
struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, count: usize) -> &'a [u8] {
        let (head, tail) = self.0.split_at(count);
        self.0 = tail;
        head
    }
    fn u8(&mut self) -> u8 {
        self.take(1)[0]
    }
    fn u16(&mut self) -> usize {
        let raw = self.take(2);
        usize::from(u16::from_le_bytes([raw[0], raw[1]]))
    }
    fn u32(&mut self) -> usize {
        let raw = self.take(4);
        usize::try_from(u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]])).unwrap()
    }
    fn optional(&mut self, len: usize) -> Option<&'a [u8]> {
        (self.u8() == 1).then(|| self.take(len))
    }
}

/// Секретні поля стану сесії: ключі тегів окремо, решта — ключі ratchet. Публічні поля (`init_id`,
/// `node_id` співрозмовника, `ad`, `dh_remote`, ключі й шифротексти X-Wing співрозмовника, лічильники)
/// пропускаються. Розмітка — `qrier-crypto`, `session.rs` і `ratchet.rs` (`to_bytes`), версія 2.
fn session_secrets(state: &[u8]) -> Vec<(u16, &[u8])> {
    const XWING_EK: usize = 1216;
    const XWING_CT: usize = 1120;
    let mut out = Vec::new();
    let mut r = Reader(state);
    assert_eq!(r.u8(), 2, "версія стану сесії");
    r.take(32 + 32); // init_id, node_id
    out.push((L_TAG_KEYS, r.take(32))); // send_tag
    out.push((L_TAG_KEYS, r.take(32))); // recv_tag
    if r.u8() == 1 {
        out.push((L_SESSIONS, r.take(32))); // wrap_key
        let inner = r.u16();
        r.take(inner); // відкритий текст першого повідомлення: текст позначено окремо, решта — картка
    }
    assert_eq!(r.u8(), 2, "версія стану ratchet");
    r.take(4 + 4 + 4 + 64); // k, max_skip, max_skipped_total, ad
    out.push((L_SESSIONS, r.take(32))); // root
    for _ in 0..2 {
        if let Some(key) = r.optional(32) {
            out.push((L_SESSIONS, key)); // send_header, recv_header
        }
    }
    out.push((L_SESSIONS, r.take(32))); // next_send_header
    out.push((L_SESSIONS, r.take(32))); // next_recv_header
    for _ in 0..3 {
        if let Some(key) = r.optional(32) {
            out.push((L_SESSIONS, key)); // send_chain, recv_chain, dh_secret
        }
    }
    r.optional(32); // dh_remote
    r.take(4 + 4 + 4 + 8 + 1); // send_number, recv_number, previous_send, chain (u64), pending_send
    if let Some(seed) = r.optional(32) {
        out.push((L_SESSIONS, seed)); // my_decapsulation: зерно X-Wing
    }
    r.optional(XWING_EK); // peer_ek
    r.optional(XWING_EK); // send_ek
    r.optional(XWING_CT); // send_ct
    for _ in 0..r.u32() {
        out.push((L_SESSIONS, r.take(32))); // header_key
        r.take(4);
        out.push((L_SESSIONS, r.take(32))); // message_key
        r.take(8);
    }
    assert!(
        r.0.is_empty(),
        "розмітка стану сесії розійшлася з qrier-crypto"
    );
    out
}

/// Seed ключів пулу pre-key (останній і одноразові); `init_id` прийнятих сесій — публічні.
fn pool_secrets(pool: &[u8]) -> Vec<&[u8]> {
    // Зерно X-Wing (32) і зерно X25519 автентифікації (32).
    const SEED: usize = 32 + 32;
    let mut r = Reader(pool);
    assert_eq!(r.u8(), 2, "версія пулу");
    let mut out = vec![r.take(SEED)];
    for _ in 0..r.u16() {
        out.push(r.take(SEED));
    }
    let responded = r.u16();
    r.take(responded * 32);
    assert!(r.0.is_empty(), "розмітка пулу розійшлася з qrier-crypto");
    out
}

/// Секрети зі стану сесій і пулу.
fn snapshot(collected: &mut Collected, node: &qrier_core::Node) {
    witness::quiet(|| {
        let snapshot = node.store().secret_snapshot().unwrap();
        for (_, state) in &snapshot.sessions {
            for (label, bytes) in session_secrets(state) {
                collected.push((label, Zeroizing::new(bytes.to_vec())));
            }
        }
        if let Some(pool) = &snapshot.pool {
            for seed in pool_secrets(pool) {
                collected.push((L_POOL, Zeroizing::new(seed.to_vec())));
            }
        }
        let qrier_store::SecretSnapshot { sessions, pool } = snapshot;
        for (_, state) in sessions {
            drop(Zeroizing::new(state));
        }
        drop(pool.map(Zeroizing::new));
    });
}

/// Ключі обох профілів: розблокування слотів тим самим PIN і pepper, окремим потоком випадковості,
/// щоб не зсунути основний.
fn profile_keys(collected: &mut Collected, path: &Path, pepper: &[u8; 32]) {
    witness::quiet(|| {
        let mut rng = TestRng::new(b"witness extraction");
        let dir = ProfileDir::open(path, &mut rng).unwrap();
        let slots = dir.read_slots().unwrap();
        for (pin, key_label, first_label) in [
            (PIN, L_PROFILE_KEY, L_FIRST_CONTACT),
            (SECOND_PIN, L_SECOND_PROFILE_KEY, L_SECOND_FIRST_CONTACT),
        ] {
            let unlocked = slots.unlock(pin.as_bytes(), pepper).unwrap();
            collected.push((
                key_label,
                Zeroizing::new(unlocked.profile_key().as_bytes().to_vec()),
            ));
            let first = derive_key(
                CONTEXT_FIRST_CONTACT,
                &[pepper, unlocked.profile_key().as_bytes()],
            );
            collected.push((first_label, Zeroizing::new(first.to_vec())));
        }
    });
}

fn identity(collected: &mut Collected, label: u16, node: &qrier_core::Node) {
    witness::quiet(|| {
        let keys = node.store().identity().unwrap().unwrap();
        collected.push((label, Zeroizing::new(keys.to_seed().to_vec())));
    });
}

/// Зустріч; у проході запису байти обох напрямків стають публічними даними.
fn meet(a: &mut Party, b: &mut Party, now: u64, collected: &mut Collected, collect: bool) {
    let mut sent = [Vec::new(), Vec::new()];
    meet_recorded(a, b, now, STREAM, &mut sent);
    if collect {
        for bytes in &sent {
            add(collected, L_PUBLIC, bytes);
        }
    }
}

/// Перевірка в живій купі: жодного секрету з `labels`.
fn assert_none_live(step: &str, labels: &[u16]) {
    let live = witness::live_labels();
    let found: Vec<String> = live
        .iter()
        .filter(|(label, _)| labels.contains(label))
        .map(|(label, count)| format!("{} ({count})", LABELS[usize::from(*label)]))
        .collect();
    assert!(found.is_empty(), "{step}: у живій купі лишились {found:?}");
}

/// Відбиток стану сесій і пулу після прийняття запитів: обидва проходи мають дати однаковий.
fn fingerprint(node: &qrier_core::Node) -> u64 {
    use std::hash::{Hash, Hasher};
    witness::quiet(|| {
        let snapshot = node.store().secret_snapshot().unwrap();
        let mut hasher = std::collections::hash_map::DefaultHasher::new();
        snapshot.sessions.hash(&mut hasher);
        snapshot.pool.hash(&mut hasher);
        let value = hasher.finish();
        let qrier_store::SecretSnapshot { sessions, pool } = snapshot;
        for (_, state) in sessions {
            drop(Zeroizing::new(state));
        }
        drop(pool.map(Zeroizing::new));
        value
    })
}

/// Увесь цикл. `collect` — прохід запису: секрети збираються, жива купа не перевіряється (у ній зібране).
/// Повертає зібране й відбиток стану для звірки повторюваності.
#[allow(clippy::too_many_lines)]
fn lifecycle(pass: &str, collect: bool) -> (Collected, u64) {
    let mut collected = Collected::new();
    let temp = TempDir::new(&format!("witness {pass}"));
    let path = temp.path().join("profile");
    let secrets = Recording {
        file: insecure_file(&temp.path().join("secrets")),
        saved: Mutex::new(None),
    };
    let mut rng = TestRng::new(b"witness a");
    let params = || NodeParams::new(POW);

    witness::step(1);
    profile::create(
        &path,
        &secrets,
        Size::Test(FILE_LEN),
        FAST,
        PIN.as_bytes(),
        NOW,
        &mut rng,
    )
    .unwrap();
    // Збережене забирається одразу: копія тесту в купі заважала б перевірці живої купи.
    let saved = witness::quiet(|| secrets.saved.lock().unwrap().take().unwrap());
    let mut pepper = [0u8; 32];
    pepper.copy_from_slice(&saved[..32]);
    let pepper = Zeroizing::new(pepper);
    if collect {
        add(&mut collected, L_PEPPER, &saved[..32]);
        add(&mut collected, L_PIN, PIN.as_bytes());
        add(&mut collected, L_SECOND_PIN, SECOND_PIN.as_bytes());
        for text in TEXTS {
            add(&mut collected, L_TEXT, text);
        }
    }
    witness::quiet(|| drop(saved));

    witness::step(2);
    profile::replace_other(
        &path,
        &secrets,
        None,
        PIN.as_bytes(),
        SECOND_PIN.as_bytes(),
        &mut rng,
    )
    .unwrap();
    if collect {
        profile_keys(&mut collected, &path, &pepper);
    }

    witness::step(3);
    let opened = profile::open(
        &path,
        &secrets,
        PIN.as_bytes(),
        FAST,
        params(),
        NOW,
        &mut rng,
    )
    .unwrap();
    let mut a = Party {
        node: opened.node,
        rng,
        temp: TempDir::new(&format!("witness {pass} a-unused")),
    };
    if collect {
        identity(&mut collected, L_IDENTITY, &a.node);
    }

    witness::step(4);
    let mut b = party("witness b");
    let card_a = card::encode(&a.card());
    if collect {
        add(&mut collected, L_PUBLIC, &card_a);
    }
    let card_a = card::decode(&card_a).unwrap();
    b.node.add_contact(&card_a, NOW).unwrap();

    witness::step(5);
    let card_b = card::encode(&b.card());
    if collect {
        add(&mut collected, L_PUBLIC, &card_b);
    }
    let card_b = card::decode(&card_b).unwrap();
    a.node.add_contact(&card_b, NOW).unwrap();

    witness::step(6);
    let b_id = b.id();
    a.node
        .send(&b_id, TEXTS[0], SenderForm::FullIdentity, NOW, &mut a.rng)
        .unwrap();

    witness::step(7);
    meet(&mut a, &mut b, NOW + 1, &mut collected, collect);
    let a_id = a.id();
    b.node
        .send(
            &a_id,
            TEXTS[1],
            SenderForm::FullIdentity,
            NOW + 2,
            &mut b.rng,
        )
        .unwrap();
    meet(&mut a, &mut b, NOW + 3, &mut collected, collect);

    witness::step(8);
    let (mut c, mut d) = (party("witness c"), party("witness d"));
    for (stranger, text) in [(&mut c, TEXTS[2]), (&mut d, TEXTS[3])] {
        // Картки одноразові: кожному незнайомому — своя (ADR-0102).
        let card = card::encode(&a.card());
        if collect {
            add(&mut collected, L_PUBLIC, &card);
        }
        let card = card::decode(&card).unwrap();
        stranger.node.add_contact(&card, NOW).unwrap();
        stranger
            .node
            .send(
                &a_id,
                text,
                SenderForm::FullIdentity,
                NOW + 4,
                &mut stranger.rng,
            )
            .unwrap();
        meet(stranger, &mut a, NOW + 5, &mut collected, collect);
    }
    if collect {
        snapshot(&mut collected, &a.node);
    }

    witness::step(9);
    let (c_id, d_id) = (c.id(), d.id());
    let Party {
        node,
        rng,
        temp: a_temp,
    } = a;
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let node = runtime.block_on(async {
        let (core, _events) = Core::spawn(node, Vec::new(), config(), rng);
        core.accept_request(c_id).await.unwrap();
        core.decline_request(d_id).await.unwrap();
        let (node, result) = core.stop().await;
        result.unwrap();
        node.unwrap()
    });
    drop(runtime);
    if collect {
        snapshot(&mut collected, &node);
    }
    let state = fingerprint(&node);

    witness::step(10);
    node.into_store().close(NOW + 6).unwrap();
    drop(a_temp);
    if !collect {
        assert_none_live(&format!("{pass}: після блокування"), &OWN);
    }

    witness::step(11);
    let mut rng = TestRng::new(b"witness a second profile");
    let second = profile::open(
        &path,
        &secrets,
        SECOND_PIN.as_bytes(),
        FAST,
        params(),
        NOW,
        &mut rng,
    )
    .unwrap();
    if collect {
        identity(&mut collected, L_SECOND_IDENTITY, &second.node);
    }
    second.node.into_store().close(NOW + 7).unwrap();

    witness::step(12);
    profile::wipe(&path, &secrets, &mut rng).unwrap();
    drop((b, c, d));
    drop(pepper);
    drop(secrets);
    drop(temp);
    witness::step(0);
    (collected, state)
}

#[test]
fn secrets_freed_unzeroized_across_the_profile_lifecycle() {
    // Прохід запису.
    let (recorded, recorded_state) = lifecycle("record", true);
    // Порядок запису важливий: перша мітка вікна лишається. Ключ першого контакту — до публічних даних,
    // бо він і в картці; інші секрети — після, щоб їхні публічні частини (ключі співрозмовника в стані
    // сесій) не давали знахідок.
    let mut per_label = [0usize; LABELS.len()];
    witness::quiet(|| {
        let order = |label: u16| match label {
            L_FIRST_CONTACT => 0,
            L_PUBLIC => 1,
            _ => 2,
        };
        let mut sorted: Vec<&(u16, Zeroizing<Vec<u8>>)> = recorded.iter().collect();
        sorted.sort_by_key(|(label, _)| order(*label));
        for (label, bytes) in sorted {
            per_label[usize::from(*label)] += witness::watch(*label, bytes);
        }
    });
    witness::secrets(!(1u64 << L_PUBLIC));
    for (label, windows) in per_label.iter().enumerate() {
        assert!(*windows > 0, "{}: жодного відбитка", LABELS[label]);
    }
    // Зібране більше не потрібне: інакше його знайшла б перевірка живої купи.
    witness::quiet(|| drop(recorded));

    // Прохід перевірки. Спершу контроль: незатерта копія PIN у купі, звільнена при озброєному свідку, —
    // знахідка; інакше перевірка нижче нічого б не доводила.
    witness::arm();
    witness::step(0);
    drop(PIN.as_bytes().to_vec());
    let control = witness::take_findings();
    assert_eq!(control.len(), 1, "свідок не помітив незатертої копії PIN");
    assert_eq!(control[0].mask, 1u64 << L_PIN);
    witness::quiet(|| drop(control));
    let (checked, checked_state) = lifecycle("check", false);
    witness::disarm();
    assert!(checked.is_empty());
    assert_eq!(
        recorded_state, checked_state,
        "другий прохід не повторив перший: відбитки описують інші ключі"
    );
    witness::sound().unwrap();

    let all: Vec<u16> = (0..u16::try_from(LABELS.len()).unwrap()).collect();
    assert_none_live("наприкінці", &all);

    let findings = witness::take_findings();
    let card_only = 1u64 << L_FIRST_CONTACT;
    let is_card = |finding: &witness::Finding| {
        finding.mask & !(1u64 << L_PUBLIC) == card_only && finding.mask & (1u64 << L_PUBLIC) != 0
    };
    witness::quiet(|| {
        for finding in findings.iter().filter(|finding| !is_card(finding)) {
            let labels: Vec<&str> = (0..LABELS.len())
                .filter(|label| finding.mask & (1u64 << label) != 0)
                .map(|label| LABELS[label])
                .collect();
            eprintln!(
                "ЗНАХІДКА: {} — крок «{}», блок {} Б\n{:?}\n{}",
                labels.join(" + "),
                STEPS[finding.step],
                finding.size,
                finding.hits,
                finding.trace
            );
        }
    });
    // Єдина дозволена категорія — копії картки: ключ тегів першого контакту за протоколом входить у
    // картку (`docs/protocol/crypto.md`, формат Card), тож у буфері картки, яку вузол створює, підписує,
    // кодує чи перевіряє, він не секрет від тих, хто картку має. Блок, де з секретів лише цей ключ, а поряд
    // — публічні дані картки, знахідкою не є. Будь-що інше — так.
    let (cards, real): (Vec<_>, Vec<_>) = findings.iter().partition(|finding| is_card(finding));
    witness::quiet(|| {
        eprintln!(
            "копій картки з ключем першого контакту (публічні за протоколом): {}",
            cards.len()
        );
    });
    assert!(
        real.is_empty(),
        "секретів звільнено незатертими: {}",
        real.len()
    );
}
