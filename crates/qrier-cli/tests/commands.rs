//! Команди CLI наскрізно: справжні профілі з PIN, файли секретів і карток, зустріч двох профілів в одному
//! процесі. Профілі малі (`--test-file-len`, фіча `test-support`), а решта шляху та сама, що в бінарнику.

mod common;

use std::path::{Path, PathBuf};

use common::store_common::{NOW, TempDir, TestRng};
use qrier_cli::app::{CliError, Env, INSECURE_WARNING, MIN_PIN_LEN, SECRETS_LEN, run};

const FILE_LEN: &str = "4194304";

/// Каталог для профілів, секретів і карток одного тесту.
struct Work {
    temp: TempDir,
    rng: TestRng,
    second: TestRng,
}

impl Work {
    fn new(name: &str) -> Self {
        Self {
            temp: TempDir::new(name),
            rng: TestRng::new(name.as_bytes()),
            second: TestRng::new(format!("{name} second").as_bytes()),
        }
    }

    fn path(&self, name: &str) -> PathBuf {
        self.temp.path().join(name)
    }

    fn arg(&self, name: &str) -> String {
        self.path(name).to_string_lossy().into_owned()
    }

    /// Виконує команду з цим вводом у момент `now`; повертає вивід без рядка попередження про запасний
    /// файл секретів. У контейнері keystore ОС немає, тож секрети — у файлі (`--insecure-secrets-file`).
    fn run_at(&mut self, now: u64, args: &[&str], input: &str) -> Result<String, CliError> {
        let mut args: Vec<String> = args.iter().map(|arg| (*arg).to_string()).collect();
        args.push("--insecure-secrets-file".into());
        let mut input = input.as_bytes();
        let mut out = Vec::new();
        let mut env = Env {
            now,
            rng: &mut self.rng,
            second_rng: &mut self.second,
            input: &mut input,
            out: &mut out,
            prompt: None,
        };
        run(&args, &mut env, || TestRng::new(b"node task"))?;
        let text = String::from_utf8(out).unwrap();
        assert!(
            text.starts_with(INSECURE_WARNING),
            "попередження друкується: {text}"
        );
        Ok(text
            .lines()
            .filter(|line| *line != INSECURE_WARNING)
            .map(|line| format!("{line}\n"))
            .collect())
    }

    fn run(&mut self, args: &[&str], input: &str) -> Result<String, CliError> {
        self.run_at(NOW, args, input)
    }

    /// `init` із малим профілем; повертає node_id.
    fn init(&mut self, name: &str, pin: &str) -> String {
        let (profile, secrets) = (self.arg(name), self.arg(&format!("{name}.secrets")));
        let out = self
            .run(
                &["init", &profile, &secrets, "--test-file-len", FILE_LEN],
                &format!("{pin}\n"),
            )
            .unwrap();
        out.trim().strip_prefix("node_id ").unwrap().to_string()
    }

    fn profile(&self, name: &str) -> [String; 2] {
        [self.arg(name), self.arg(&format!("{name}.secrets"))]
    }

    fn card(&mut self, name: &str, pin: &str) -> String {
        let [profile, secrets] = self.profile(name);
        let file = self.arg(&format!("{name}.card"));
        self.run(&["card", &profile, &secrets, &file], &format!("{pin}\n"))
            .unwrap();
        file
    }

    fn add(&mut self, name: &str, pin: &str, card: &str) -> String {
        let [profile, secrets] = self.profile(name);
        self.run(
            &["add-contact", &profile, &secrets, card],
            &format!("{pin}\n"),
        )
        .unwrap()
    }

    fn inbox(&mut self, name: &str, pin: &str) -> Vec<String> {
        let [profile, secrets] = self.profile(name);
        self.run(&["inbox", &profile, &secrets], &format!("{pin}\n"))
            .unwrap()
            .lines()
            .map(str::to_string)
            .collect()
    }

    fn meet(&mut self, a: (&str, &str), b: (&str, &str)) -> String {
        let [profile_a, secrets_a] = self.profile(a.0);
        let [profile_b, secrets_b] = self.profile(b.0);
        self.run(
            &["meet", &profile_a, &secrets_a, &profile_b, &secrets_b],
            &format!("{}\n{}\n", a.1, b.1),
        )
        .unwrap()
    }
}

/// Студентський шлях з `overview.md`: два профілі, обмін картками, повідомлення, зустріч, вхідні.
#[test]
fn two_profiles_exchange_cards_and_a_message_is_delivered() {
    let mut w = Work::new("cli flow");
    let alice = w.init("alice", "111111");
    let bob = w.init("bob", "222222");
    assert_eq!(alice.len(), 64);
    assert_ne!(alice, bob);

    let card_a = w.card("alice", "111111");
    let card_b = w.card("bob", "222222");
    assert_eq!(
        w.add("alice", "111111", &card_b).trim(),
        format!("contact {bob}")
    );
    assert_eq!(
        w.add("bob", "222222", &card_a).trim(),
        format!("contact {alice}")
    );

    let [profile, secrets] = w.profile("alice");
    let sent = w
        .run(
            &["send", &profile, &secrets, &bob, "привіт, Бобе"],
            "111111\n",
        )
        .unwrap();
    assert!(
        sent.starts_with("sent ") && sent.trim().ends_with("lamport 1"),
        "{sent}"
    );
    assert!(w.inbox("bob", "222222").is_empty());

    let report = w.meet(("alice", "111111"), ("bob", "222222"));
    let lines: Vec<&str> = report.lines().collect();
    assert_eq!(lines.len(), 2, "{report}");
    assert!(
        lines[0].starts_with(&format!("A {alice} outcome Some(Completed)")),
        "{report}"
    );
    assert!(
        lines[1].starts_with(&format!("B {bob} outcome Some(Completed) received 1")),
        "{report}"
    );

    let inbox = w.inbox("bob", "222222");
    assert_eq!(inbox.len(), 1);
    assert!(
        inbox[0].starts_with(&format!("{alice} 1 {NOW} ")),
        "{}",
        inbox[0]
    );
    assert!(inbox[0].ends_with("привіт, Бобе"));

    // Відповідь іде в той самий бік, а доказ першого повідомлення повертається до Аліси.
    let [profile, secrets] = w.profile("bob");
    w.run(
        &["send", &profile, &secrets, &alice, "привіт", "--short"],
        "222222\n",
    )
    .unwrap();
    let report = w.meet(("bob", "222222"), ("alice", "111111"));
    assert!(
        report
            .lines()
            .nth(1)
            .unwrap()
            .contains("received 1 acked 1"),
        "{report}"
    );
    assert_eq!(w.inbox("alice", "111111").len(), 1);
}

#[test]
fn wrong_or_short_pin_is_refused_and_changes_nothing() {
    let mut w = Work::new("cli pin");
    let [profile, secrets] = w.profile("carol");
    let short = "1".repeat(MIN_PIN_LEN - 1);
    let error = w.run(
        &["init", &profile, &secrets, "--test-file-len", FILE_LEN],
        &format!("{short}\n"),
    );
    assert!(matches!(error, Err(CliError::Pin)));
    assert!(!Path::new(&profile).exists(), "профіль не створено");

    w.init("carol", "333333");
    let error = w.run(&["inbox", &profile, &secrets], "333334\n");
    assert!(matches!(error, Err(CliError::WrongPin)));
    let error = w.run(&["inbox", &profile, &secrets], "");
    assert!(matches!(error, Err(CliError::Pin)));
    assert!(w.inbox("carol", "333333").is_empty());
}

#[test]
fn secrets_file_is_separate_and_not_overwritten() {
    let mut w = Work::new("cli secrets");
    w.init("dave", "444444");
    let [profile, secrets] = w.profile("dave");
    let bytes = std::fs::read(&secrets).unwrap();
    assert_eq!(bytes.len(), SECRETS_LEN);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&secrets).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
    }
    assert!(
        Path::new(&secrets).parent() != Some(Path::new(&profile)),
        "секрети поза каталогом профілю"
    );
    // Другий `init` у той самий профіль і ті самі секрети не перезаписує нічого.
    let again = w.run(
        &["init", &profile, &secrets, "--test-file-len", FILE_LEN],
        "444444\n",
    );
    assert!(again.is_err());
    assert_eq!(std::fs::read(&secrets).unwrap(), bytes);
    assert!(w.inbox("dave", "444444").is_empty());

    // Новий профіль із наявним файлом секретів теж не перезаписує його.
    let fresh = w.arg("dave2");
    let again = w.run(
        &["init", &fresh, &secrets, "--test-file-len", FILE_LEN],
        "444444\n",
    );
    assert!(matches!(
        again,
        Err(CliError::Keystore(qrier_keystore::KeystoreError::Exists))
    ));
    assert_eq!(std::fs::read(&secrets).unwrap(), bytes);
    assert!(w.inbox("dave", "444444").is_empty());

    // Чужі секрети профілю не відкривають.
    w.init("erin", "555555");
    let [_, other] = w.profile("erin");
    let error = w.run(&["inbox", &profile, &other], "444444\n");
    assert!(matches!(error, Err(CliError::WrongPin)));
    std::fs::write(w.path("short.secrets"), [0u8; 10]).unwrap();
    let short = w.arg("short.secrets");
    let error = w.run(&["inbox", &profile, &short], "444444\n");
    assert!(
        matches!(error, Err(CliError::WrongPin)),
        "пошкоджені секрети відмовляють так само, як чужий PIN"
    );
}

#[test]
fn bad_arguments_and_inputs_are_errors() {
    let mut w = Work::new("cli args");
    for args in [
        &[][..],
        &["init"],
        &["what", "a", "b"],
        &["inbox", "a", "b", "c"],
    ] {
        assert!(
            matches!(w.run(args, ""), Err(CliError::Usage(_))),
            "{args:?}"
        );
    }
    w.init("frank", "666666");
    let [profile, secrets] = w.profile("frank");
    let error = w.run(&["send", &profile, &secrets, "abcd", "x"], "666666\n");
    assert!(matches!(error, Err(CliError::BadInput(_))));
    let unknown = "00".repeat(32);
    let error = w.run(&["send", &profile, &secrets, &unknown, "x"], "666666\n");
    assert!(matches!(
        error,
        Err(CliError::Node(qrier_core::NodeError::NoContact))
    ));

    std::fs::write(w.path("garbage.card"), [7u8; 100]).unwrap();
    let garbage = w.arg("garbage.card");
    let error = w.run(&["add-contact", &profile, &secrets, &garbage], "666666\n");
    assert!(matches!(
        error,
        Err(CliError::Card(qrier_core::card::CardFileError::NotACard))
    ));
}

/// Коротка форма першого повідомлення доходить лише до того, хто вже знає картку відправника, а повна
/// доходить і без неї (`docs/plan-core.md`, вимога 24).
#[test]
fn short_first_message_needs_the_sender_card_on_the_other_side() {
    let mut w = Work::new("cli short");
    w.init("ivan", "123123");
    let jane = w.init("jane", "321321");
    let card = w.card("jane", "321321");
    w.add("ivan", "123123", &card);
    let [profile, secrets] = w.profile("ivan");
    w.run(
        &["send", &profile, &secrets, &jane, "коротко", "--short"],
        "123123\n",
    )
    .unwrap();
    w.meet(("ivan", "123123"), ("jane", "321321"));
    assert!(w.inbox("jane", "321321").is_empty(), "Джейн не знає Івана");

    let mut w = Work::new("cli full");
    w.init("ivan", "123123");
    let jane = w.init("jane", "321321");
    let card = w.card("jane", "321321");
    w.add("ivan", "123123", &card);
    let [profile, secrets] = w.profile("ivan");
    w.run(&["send", &profile, &secrets, &jane, "повністю"], "123123\n")
        .unwrap();
    w.meet(("ivan", "123123"), ("jane", "321321"));
    // Повна форма від незнайомого — запит (ADR-0085): у `requests`, не в `inbox`, доки його не прийнято.
    assert!(w.inbox("jane", "321321").is_empty());
    let [profile, secrets] = w.profile("jane");
    let requests = w
        .run(&["requests", &profile, &secrets], "321321\n")
        .unwrap();
    let lines: Vec<&str> = requests.lines().collect();
    assert_eq!(lines.len(), 2, "{requests}");
    let ivan = lines[0].split(' ').nth(1).unwrap().to_owned();
    assert!(
        lines[0].starts_with(&format!(
            "request {ivan} messages 1 first {NOW} last {NOW} fingerprint -"
        )),
        "{requests}"
    );
    assert!(lines[1].starts_with(&format!("{ivan} 1 {NOW} ")) && lines[1].ends_with("повністю"));
    // Відповісти запиту не можна, доки його не прийнято.
    assert!(
        w.run(
            &["send", &profile, &secrets, &ivan, "відповідь"],
            "321321\n"
        )
        .is_err()
    );
    let accepted = w
        .run(&["accept", &profile, &secrets, &ivan], "321321\n")
        .unwrap();
    assert_eq!(accepted.trim(), format!("accepted {ivan}"));
    assert_eq!(w.inbox("jane", "321321").len(), 1);
    assert!(
        w.run(&["requests", &profile, &secrets], "321321\n")
            .unwrap()
            .is_empty()
    );
    w.run(
        &["send", &profile, &secrets, &ivan, "відповідь"],
        "321321\n",
    )
    .unwrap();
    assert!(
        w.run(&["accept", &profile, &secrets, &ivan], "321321\n")
            .is_err(),
        "уже не запит"
    );
}

/// `decline` видаляє запит і його повідомлення; наступні повідомлення відхиленого не приходять.
#[test]
fn a_declined_request_disappears_and_its_sender_is_refused() {
    let mut w = Work::new("cli decline");
    w.init("ivan", "123123");
    let jane = w.init("jane", "321321");
    let card = w.card("jane", "321321");
    w.add("ivan", "123123", &card);
    let [ivan_profile, ivan_secrets] = w.profile("ivan");
    w.run(
        &["send", &ivan_profile, &ivan_secrets, &jane, "спам"],
        "123123\n",
    )
    .unwrap();
    w.meet(("ivan", "123123"), ("jane", "321321"));
    let [profile, secrets] = w.profile("jane");
    let requests = w
        .run(&["requests", &profile, &secrets], "321321\n")
        .unwrap();
    let ivan = requests.split(' ').nth(1).unwrap().to_owned();
    let declined = w
        .run(&["decline", &profile, &secrets, &ivan], "321321\n")
        .unwrap();
    assert_eq!(declined.trim(), format!("declined {ivan}"));
    assert!(
        w.run(&["requests", &profile, &secrets], "321321\n")
            .unwrap()
            .is_empty()
    );
    w.run(
        &["send", &ivan_profile, &ivan_secrets, &jane, "ще спам"],
        "123123\n",
    )
    .unwrap();
    w.meet(("ivan", "123123"), ("jane", "321321"));
    assert!(
        w.run(&["requests", &profile, &secrets], "321321\n")
            .unwrap()
            .is_empty()
    );
    assert!(w.inbox("jane", "321321").is_empty());
    assert!(
        w.run(&["decline", &profile, &secrets, &ivan], "321321\n")
            .is_err(),
        "запиту вже немає"
    );
}

#[test]
fn card_expires_after_its_days() {
    let mut w = Work::new("cli days");
    w.init("gina", "777777");
    w.init("hugo", "888888");
    let [profile, secrets] = w.profile("gina");
    let file = w.arg("gina.card");
    w.run(
        &["card", &profile, &secrets, &file, "--days", "1"],
        "777777\n",
    )
    .unwrap();
    // Через дві доби картка вже недійсна.
    let [hugo, hugo_secrets] = w.profile("hugo");
    let later = NOW + 2 * 86_400;
    let error = w.run_at(
        later,
        &["add-contact", &hugo, &hugo_secrets, &file],
        "888888\n",
    );
    assert!(error.is_err());
    assert!(
        w.run(&["add-contact", &hugo, &hugo_secrets, &file], "888888\n")
            .is_ok()
    );
    // Наявний файл картки не перезаписується.
    let error = w.run(&["card", &profile, &secrets, &file], "777777\n");
    assert!(matches!(error, Err(CliError::Io(_))));
}

/// Без keystore ОС секрети не лягають у файл тихо: потрібен явний прапорець (рішення власника 2026-11-10).
#[cfg(not(windows))]
#[test]
fn without_a_system_keystore_the_insecure_file_needs_the_flag() {
    let mut w = Work::new("cli keystore");
    let [profile, secrets] = w.profile("erin");
    let args: Vec<String> = ["init", &profile, &secrets, "--test-file-len", FILE_LEN]
        .iter()
        .map(|arg| (*arg).to_string())
        .collect();
    let mut input = &b"555555\n"[..];
    let mut out = Vec::new();
    let mut env = Env {
        now: NOW,
        rng: &mut w.rng,
        second_rng: &mut w.second,
        input: &mut input,
        out: &mut out,
        prompt: None,
    };
    let error = run(&args, &mut env, || TestRng::new(b"node task")).unwrap_err();
    assert!(
        error.to_string().contains("--insecure-secrets-file"),
        "{error}"
    );
    assert!(!std::path::Path::new(&secrets).exists());
    assert!(!std::path::Path::new(&profile).exists());
}

/// Підказка PIN іде лише туди, куди її спрямовує `prompt` (у бінарнику — stderr за терміналу), по одній
/// на кожен PIN; вивід команди вона не змінює.
#[test]
fn pin_prompt_goes_only_to_the_prompt_stream() {
    let mut w = Work::new("cli prompt");
    let [profile, secrets] = w.profile("frank");
    let command = |first: &str, extra: &[&str]| -> Vec<String> {
        [
            &[first, &profile, &secrets, "--insecure-secrets-file"][..],
            extra,
        ]
        .concat()
        .iter()
        .map(|arg| (*arg).to_string())
        .collect()
    };
    for (args, input, prompts) in [
        (
            command("init", &["--test-file-len", FILE_LEN]),
            &b"666666\n"[..],
            "PIN: ",
        ),
        (
            command("pin", &["--second-profile"]),
            &b"666666\n777777\n"[..],
            "PIN: Новий PIN: ",
        ),
    ] {
        let mut input = input;
        let mut out = Vec::new();
        let mut prompt = Vec::new();
        let mut env = Env {
            now: NOW,
            rng: &mut w.rng,
            second_rng: &mut w.second,
            input: &mut input,
            out: &mut out,
            prompt: Some(&mut prompt),
        };
        run(&args, &mut env, || TestRng::new(b"node task")).unwrap();
        assert_eq!(String::from_utf8(prompt).unwrap(), prompts);
        assert!(!String::from_utf8(out).unwrap().contains("PIN: "));
    }
}

/// Відбиток із дванадцяти слів: власний (за PIN) і чужий (за `node_id`, без профілю) однакові для того
/// самого вузла (рішення власника 2026-11-10).
#[test]
fn own_fingerprint_matches_the_one_computed_from_node_id() {
    let mut w = Work::new("cli fingerprint");
    let node_id = w.init("gina", "888888");
    let [profile, secrets] = w.profile("gina");
    let own = w
        .run(&["fingerprint", &profile, &secrets], "888888\n")
        .unwrap();
    let words = own.trim().strip_prefix("fingerprint ").unwrap().to_owned();
    assert_eq!(words.split(' ').count(), 12, "{own}");

    let args = vec!["fingerprint".to_owned(), node_id];
    let mut input = &b""[..];
    let mut out = Vec::new();
    let mut env = Env {
        now: NOW,
        rng: &mut w.rng,
        second_rng: &mut w.second,
        input: &mut input,
        out: &mut out,
        prompt: None,
    };
    run(&args, &mut env, || TestRng::new(b"node task")).unwrap();
    assert_eq!(
        String::from_utf8(out).unwrap().trim(),
        format!("fingerprint {words}")
    );
}

/// `delete-contact` видаляє контакт тією самою логікою, що й вікно (ADR-0105); вдруге — помилка.
#[test]
fn delete_contact_removes_the_contact_and_its_history() {
    let mut w = Work::new("cli delete");
    let ivan = w.init("ivan", "123123");
    w.init("jane", "321321");
    let card = w.card("ivan", "123123");
    w.add("jane", "321321", &card);
    let [profile, secrets] = w.profile("jane");
    w.run(&["send", &profile, &secrets, &ivan, "привіт"], "321321\n")
        .unwrap();
    let deleted = w
        .run(&["delete-contact", &profile, &secrets, &ivan], "321321\n")
        .unwrap();
    assert_eq!(deleted.trim(), format!("deleted {ivan}"));
    assert!(
        w.run(&["send", &profile, &secrets, &ivan, "ще"], "321321\n")
            .is_err(),
        "без картки контакту не надіслати"
    );
    assert!(
        w.run(&["delete-contact", &profile, &secrets, &ivan], "321321\n")
            .is_err(),
        "контакта вже немає"
    );
}
