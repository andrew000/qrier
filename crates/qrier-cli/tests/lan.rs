//! Два процеси `qrier-cli lan` у мережі контейнера: знаходять один одного через mDNS, ведуть зустрічі
//! TCP, повідомлення доходить в обидва боки, а ACK повертається відправнику на наступній зустрічі.
//! Профілі малі (`--test-file-len`, фіча `test-support`) і створюються в цьому процесі за системним
//! часом: дочірні процеси працюють за тим самим годинником.

mod common;

use std::io::Write;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::time::{SystemTime, UNIX_EPOCH};

use common::store_common::{TempDir, TestRng};
use qrier_cli::app::{Env, INSECURE_WARNING, run};

const FILE_LEN: &str = "4194304";

struct Work {
    temp: TempDir,
    rng: TestRng,
    second: TestRng,
    now: u64,
}

impl Work {
    fn new(name: &str) -> Self {
        Self {
            temp: TempDir::new(name),
            rng: TestRng::new(name.as_bytes()),
            second: TestRng::new(format!("{name} second").as_bytes()),
            now: SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_secs(),
        }
    }

    fn arg(&self, name: &str) -> String {
        self.temp.path().join(name).to_string_lossy().into_owned()
    }

    fn profile(&self, name: &str) -> [String; 2] {
        [self.arg(name), self.arg(&format!("{name}.secrets"))]
    }

    /// Команда з PIN; у контейнері keystore ОС немає, тож секрети — у файлі (`--insecure-secrets-file`),
    /// а рядок попередження з виводу прибирається.
    fn run(&mut self, args: &[&str], pin: &str) -> String {
        let mut args: Vec<String> = args.iter().map(|arg| (*arg).to_string()).collect();
        args.push("--insecure-secrets-file".into());
        let input = format!("{pin}\n");
        let mut input = input.as_bytes();
        let mut out = Vec::new();
        let mut env = Env {
            now: self.now,
            rng: &mut self.rng,
            second_rng: &mut self.second,
            input: &mut input,
            out: &mut out,
            prompt: None,
        };
        run(&args, &mut env, || TestRng::new(b"node task")).unwrap();
        String::from_utf8(out)
            .unwrap()
            .lines()
            .filter(|line| *line != INSECURE_WARNING)
            .map(|line| {
                format!(
                    "{line}
"
                )
            })
            .collect()
    }

    fn init(&mut self, name: &str, pin: &str) -> String {
        let [profile, secrets] = self.profile(name);
        let out = self.run(
            &["init", &profile, &secrets, "--test-file-len", FILE_LEN],
            pin,
        );
        out.trim().strip_prefix("node_id ").unwrap().to_string()
    }

    fn card(&mut self, name: &str, pin: &str) -> String {
        let [profile, secrets] = self.profile(name);
        let file = self.arg(&format!("{name}.card"));
        self.run(&["card", &profile, &secrets, &file], pin);
        file
    }

    fn add(&mut self, name: &str, pin: &str, card: &str) {
        let [profile, secrets] = self.profile(name);
        self.run(&["add-contact", &profile, &secrets, card], pin);
    }

    fn send(&mut self, name: &str, pin: &str, to: &str, text: &str) {
        let [profile, secrets] = self.profile(name);
        self.run(&["send", &profile, &secrets, to, text], pin);
    }

    fn inbox(&mut self, name: &str, pin: &str) -> String {
        let [profile, secrets] = self.profile(name);
        self.run(&["inbox", &profile, &secrets], pin)
    }
}

/// Запускає `qrier-cli run` для профілю; у стандартний ввід — PIN, потім команди `send`.
fn spawn_run(
    profile: &[String; 2],
    pin: &str,
    sends: &[String],
    extra: &[&str],
) -> std::process::Child {
    let mut child = Command::new(PathBuf::from(env!("CARGO_BIN_EXE_qrier-cli")))
        .args([
            "run",
            &profile[0],
            &profile[1],
            "--seconds",
            "25",
            "--remeet",
            "5",
            "--insecure-secrets-file",
        ])
        .args(extra)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(format!("{pin}\n{}", sends.concat()).as_bytes())
        .unwrap();
    child
}

fn finish(child: std::process::Child) -> String {
    let output = child.wait_with_output().unwrap();
    let text = String::from_utf8(output.stdout).unwrap();
    assert!(
        output.status.success(),
        "{text}\n{}",
        String::from_utf8_lossy(&output.stderr)
    );
    text
}

/// Сума `<поле> N` у рядках `meeting …`.
fn total(report: &str, field: &str) -> usize {
    report
        .lines()
        .filter(|line| line.starts_with("meeting "))
        .filter_map(|line| {
            let mut words = line.split_whitespace();
            words.find(|word| *word == field)?;
            words.next()?.parse::<usize>().ok()
        })
        .sum()
}

fn exchange(passive_b: bool) {
    let name = if passive_b { "lan passive" } else { "lan both" };
    let mut w = Work::new(name);
    let alice = w.init("alice", "111111");
    let bob = w.init("bob", "222222");
    let card_a = w.card("alice", "111111");
    let card_b = w.card("bob", "222222");
    w.add("alice", "111111", &card_b);
    w.add("bob", "222222", &card_a);
    w.send("alice", "111111", &bob, "hello bob over lan");
    // B надсилає вже під час роботи, стандартним вводом (рішення власника 2026-11-10).
    let from_b = vec![format!(
        "send {alice} hello alice over lan
"
    )];

    let extra: &[&str] = if passive_b { &["--passive"] } else { &[] };
    let a = spawn_run(&w.profile("alice"), "111111", &[], &[]);
    let b = spawn_run(&w.profile("bob"), "222222", &from_b, extra);
    let (report_a, report_b) = (finish(a), finish(b));

    assert!(
        total(&report_a, "received") >= 1,
        "A:\n{report_a}\nB:\n{report_b}"
    );
    assert!(
        total(&report_b, "received") >= 1,
        "A:\n{report_a}\nB:\n{report_b}"
    );
    assert!(
        total(&report_a, "acked") >= 1 && total(&report_b, "acked") >= 1,
        "ACK повернувся обом:\nA:\n{report_a}\nB:\n{report_b}"
    );
    assert!(w.inbox("alice", "111111").contains("hello alice over lan"));
    assert!(w.inbox("bob", "222222").contains("hello bob over lan"));
}

/// Обидва сценарії по черзі в одному тесті: усі процеси мають ту саму IP-адресу контейнера, а
/// транспорт обмежує вхідні лінки й нові з'єднання за адресою джерела (ADR-0069). Паралельні
/// сценарії ділили б ці ліміти й бачили б вузли одне одного.
#[test]
fn two_processes_deliver_both_ways_also_with_a_passive_node() {
    exchange(false);
    exchange(true);
}
