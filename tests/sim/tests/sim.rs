//! Перевірки самого симулятора (`docs/plan-router-sim.md` §7.3): розбір сценарію, межі руху, сітка
//! контактів, детермінізм (V5), збереження копій (V2), інваріанти сховищ (V6) і бюджет зустрічі (V7).

use std::collections::BTreeSet;

use qrier_sim::draw;
use qrier_sim::engine::{Message, MessageKind, Sim};
use qrier_sim::report::{
    Criterion, Header, criterion, criterion_table, meetings_csv, messages_csv, percentile,
};
use qrier_sim::scenario::{Mobility, Scenario};
use qrier_sim::trace::{self, Contact};

const BASE: &str = include_str!("../scenarios/sa-10x1.toml");

/// Сценарій із заміною цілих рядків `ключ = …`: кожен ключ має бути у файлі рівно один раз.
fn with(changes: &[(&str, &str)]) -> String {
    let mut text = BASE.to_owned();
    for (key, value) in changes {
        let prefix = format!("{key} = ");
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(
            lines
                .iter()
                .filter(|line| line.starts_with(&prefix))
                .count(),
            1,
            "ключ {key}"
        );
        text = lines
            .iter()
            .map(|line| {
                if line.starts_with(&prefix) {
                    format!("{prefix}{value}")
                } else {
                    (*line).to_owned()
                }
            })
            .collect::<Vec<_>>()
            .join("\n");
    }
    text
}

fn parse(text: &str) -> Scenario {
    Scenario::parse(text).unwrap()
}

#[test]
fn committed_scenarios_parse() {
    for text in [
        BASE,
        include_str!("../scenarios/sa-10x7.toml"),
        include_str!("../scenarios/sa-100x7-trace-a.toml"),
        include_str!("../scenarios/sa-100x7-trace-b.toml"),
        include_str!("../scenarios/s1-100x7.toml"),
        include_str!("../scenarios/s2-20x7-spray-prophet.toml"),
        include_str!("../scenarios/s2-20x7-addressee-only.toml"),
        include_str!("../scenarios/s2-20x7-spray-wait.toml"),
        include_str!("../scenarios/s2-20x7-spray-prophet-keep.toml"),
        include_str!("../scenarios/s2-20x7-epidemic.toml"),
    ] {
        let scenario = parse(text);
        assert!(matches!(scenario.mobility, Mobility::Workday(_)));
    }
    let v1 = parse(include_str!("../scenarios/v1-rwp-50x1.toml"));
    assert!(matches!(v1.mobility, Mobility::Rwp(_)));
    let base = parse(BASE);
    assert_eq!(base.nodes, 10);
    assert_eq!(base.node.direct_copies, 8);
    assert_eq!(base.radio.low_bytes_per_s, 12_500);
}

#[test]
fn zero_workers_is_an_error() {
    let error = Scenario::parse(&with(&[("workers", "0")])).unwrap_err();
    assert!(error.0.contains("run.workers"), "{error}");
}

#[test]
fn missing_key_is_an_error() {
    let text = BASE.replace("range_m = 30.0\n", "");
    let error = Scenario::parse(&text).unwrap_err();
    assert!(error.0.contains("radio.range_m"), "{error}");
}

#[test]
fn unknown_key_is_an_error() {
    let text = BASE.replace("range_m = 30.0\n", "range_m = 30.0\nrange_feet = 98.0\n");
    let error = Scenario::parse(&text).unwrap_err();
    assert!(error.0.contains("radio.range_feet"), "{error}");
    let text = format!("{BASE}\n[extra]\nx = 1\n");
    assert!(Scenario::parse(&text).unwrap_err().0.contains("[extra]"));
}

#[test]
fn integer_where_a_real_is_expected_is_an_error() {
    let error = Scenario::parse(&with(&[("range_m", "30")])).unwrap_err();
    assert!(error.0.contains("крапкою"), "{error}");
}

#[test]
fn unknown_model_and_bad_speeds_are_errors() {
    assert!(Scenario::parse(&with(&[("model", "\"levy\"")])).is_err());
    assert!(Scenario::parse(&with(&[("speed_min_mps", "0.0")])).is_err());
    assert!(Scenario::parse(&with(&[("in_cluster_share", "1.5")])).is_err());
}

fn rwp(nodes: usize, seconds: u64) -> String {
    with(&[
        ("nodes", &nodes.to_string()),
        ("duration_s", &seconds.to_string()),
        ("criterion_window_s", &seconds.to_string()),
    ])
    .replace(
        "model = \"workday\"\n\n[mobility.workday]",
        "model = \"rwp\"\n\n[mobility.rwp]",
    )
    .lines()
    .filter(|line| {
        ![
            "home_clusters",
            "work_clusters",
            "cluster_radius_m",
            "work_start_s",
            "work_end_s",
        ]
        .iter()
        .chain(&[
            "schedule_jitter_s",
            "evening_probability",
            "evening_min_s",
            "evening_max_s",
            "cluster_pause_min_s",
            "cluster_pause_max_s",
        ])
        .any(|key| line.starts_with(&format!("{key} = ")))
    })
    .collect::<Vec<_>>()
    .join("\n")
}

#[test]
fn nodes_stay_inside_the_area() {
    for text in [with(&[("duration_s", "86_400")]), rwp(10, 86_400)] {
        let scenario = parse(&text);
        let mut rng = draw::stream(7, "mobility", 0);
        let mut world = qrier_sim::mobility::World::new(&scenario, &mut rng);
        let side = scenario.area.side_m;
        for _ in 0..86_400 / 60 {
            world.advance(60.0, &mut rng);
            for point in world.positions() {
                assert!((0.0..=side).contains(&point.x) && (0.0..=side).contains(&point.y));
            }
        }
    }
}

/// Сітка з коміркою в радіус дає ті самі контакти, що й перебір усіх пар.
#[test]
fn trace_matches_brute_force_pairs() {
    let scenario = parse(&rwp(30, 3_600));
    let built = trace::build(&scenario, &mut draw::stream(3, "mobility", 0));
    let mut rng = draw::stream(3, "mobility", 0);
    let mut world = qrier_sim::mobility::World::new(&scenario, &mut rng);
    let range = scenario.radio.range_m;
    let mut open: std::collections::BTreeMap<(u32, u32), u64> = std::collections::BTreeMap::new();
    let mut contacts = Vec::new();
    for t in 0..3_600 {
        let positions = world.positions();
        let mut now = BTreeSet::new();
        for a in 0..positions.len() {
            for b in a + 1..positions.len() {
                let (pa, pb) = (positions[a], positions[b]);
                if (pa.x - pb.x).hypot(pa.y - pb.y) <= range {
                    now.insert((a as u32, b as u32));
                }
            }
        }
        let ended: Vec<_> = open.keys().filter(|p| !now.contains(p)).copied().collect();
        for pair in ended {
            let start = open.remove(&pair).unwrap();
            contacts.push(Contact {
                start,
                a: pair.0,
                b: pair.1,
                end: t,
            });
        }
        for pair in now {
            open.entry(pair).or_insert(t);
        }
        if t + 1 < 3_600 {
            world.advance(1.0, &mut rng);
        }
    }
    for ((a, b), start) in open {
        contacts.push(Contact {
            start,
            a,
            b,
            end: 3_600,
        });
    }
    contacts.sort_unstable();
    assert!(!contacts.is_empty());
    assert_eq!(built.contacts, contacts);
}

#[test]
fn trace_depends_only_on_the_seed() {
    let scenario = parse(BASE);
    let first = trace::build(&scenario, &mut draw::stream(1, "mobility", 0));
    let again = trace::build(&scenario, &mut draw::stream(1, "mobility", 0));
    let other = trace::build(&scenario, &mut draw::stream(2, "mobility", 0));
    assert_eq!(first.hash, again.hash);
    assert_ne!(first.hash, other.hash);
}

#[test]
fn nearest_rank_percentile() {
    let values: Vec<u64> = (1..=20).collect();
    assert_eq!(percentile(&values, 50), Some(10));
    assert_eq!(percentile(&values, 95), Some(19));
    assert_eq!(percentile(&values, 100), Some(20));
    assert_eq!(percentile(&[], 50), None);
}

/// Малий прогін зі справжніми вузлами: 6 вузлів, 3 години, профілі в тимчасовому каталозі.
fn small(name: &str) -> Scenario {
    let dir = std::env::temp_dir().join("qrier-sim-tests");
    parse(&with(&[
        ("name", &format!("\"{name}\"")),
        ("nodes", "6"),
        ("duration_s", "10_800"),
        ("profiles_dir", &format!("{:?}", dir.display().to_string())),
        ("profile_file_bytes", "4_194_304"),
        ("contacts_per_node", "2"),
        ("criterion_pairs", "2"),
        ("criterion_messages", "6"),
        ("criterion_window_s", "3_600"),
        ("messages_per_node_per_day", "48.0"),
        ("work_start_s", "3_600"),
        ("work_end_s", "7_200"),
        ("schedule_jitter_s", "600"),
        ("home_clusters", "3"),
        ("work_clusters", "3"),
        ("cluster_radius_m", "40.0"),
    ]))
}

fn header(scenario: &Scenario) -> Header {
    Header {
        scenario: scenario.run.name.clone(),
        seed: 5,
        commit: "test".to_owned(),
        rustc: "test".to_owned(),
        scenario_hash: String::new(),
        trace_hash: String::new(),
    }
}

/// V5: той самий сценарій і зерно дають побайтово однакові повідомлення й зустрічі. V2, V6, V7
/// не порушено, а зустрічі справді щось доставили.
#[test]
fn same_seed_gives_identical_results_and_checks_hold() {
    let mut outputs = Vec::new();
    for run in ["v5-a", "v5-b"] {
        let scenario = small(run);
        let trace = trace::build(&scenario, &mut draw::stream(5, "mobility", 0));
        let outcomes = Sim::new(&scenario, &trace, 5).unwrap().run().unwrap();
        let c = outcomes.counters;
        assert_eq!(c.copy_violations, 0, "V2");
        assert_eq!(c.invariant_failures, 0, "V6");
        assert_eq!(c.budget_violations, 0, "V7");
        // Після ADR-0063 збіг тега не дає копій ні адресату ACK, ні за хибного збігу. Хибних збігів на 6
        // вузлах майже немає, тож другий лічильник тут лише перевіряє, що шлях компілюється й лічить.
        assert_eq!(c.tag_copies_to_addressee, 0, "ACK-bundle в адресата");
        assert_eq!(c.tag_copies_false_match, 0, "хибний збіг");
        assert!(!outcomes.meetings.is_empty());
        assert!(
            outcomes
                .messages
                .iter()
                .any(|m| m.delivered.is_some() && m.kind != MessageKind::Reply),
            "нічого не доставлено"
        );
        // Назва сценарію відрізняється лише каталогом профілів, тому заголовок однаковий.
        let mut scenario_for_header = scenario.clone();
        scenario_for_header.run.name = "v5".to_owned();
        let header = header(&scenario_for_header);
        outputs.push((
            messages_csv(&header, &outcomes.messages),
            meetings_csv(&header, &outcomes.meetings),
        ));
    }
    assert_eq!(outputs[0], outputs[1]);
}

/// Критерій зерна переходить від дочірнього процесу до батьківського рядком тексту без втрат.
#[test]
fn criterion_line_round_trips() {
    let mut c = Criterion {
        sent: 300,
        eligible: 120,
        delivered: 111,
        never_met: (40, 37),
        latency_s: (Some(52_000), None),
        holders: 777,
        k16: [9, 7, 1],
        ..Criterion::default()
    };
    c.couriers.insert(0, 3);
    c.couriers.insert(4, 108);
    assert_eq!(Criterion::from_line(&c.to_line()), Some(c.clone()));
    let empty = Criterion::default();
    assert_eq!(Criterion::from_line(&empty.to_line()), Some(empty));
    assert_eq!(Criterion::from_line("criterion sent=1"), None);
    assert_eq!(
        Criterion::from_line(&c.to_line().replace("k16=9/7/1", "k16=9/7")),
        None
    );
}

/// `run.workers` змінює лише те, скільки зерен іде одночасно (дочірніми процесами): детерміновані файли
/// й таблиця критерію ті самі, що за одного зерна за раз. Порівнюється все, крім рядка заголовка, де
/// стоять назва й BLAKE3 сценарію.
#[test]
fn workers_do_not_change_the_results() {
    let root = std::env::temp_dir().join("qrier-sim-workers");
    let _ = std::fs::remove_dir_all(&root);
    let mut outputs = Vec::new();
    for workers in ["1", "2"] {
        let name = format!("workers-{workers}");
        let text = with(&[
            ("name", &format!("\"{name}\"")),
            ("seeds", "[5, 6]"),
            ("workers", workers),
            ("nodes", "6"),
            ("duration_s", "10_800"),
            (
                "profiles_dir",
                &format!("{:?}", root.join("profiles").display().to_string()),
            ),
            ("profile_file_bytes", "4_194_304"),
            ("contacts_per_node", "2"),
            ("criterion_pairs", "2"),
            ("criterion_messages", "6"),
            ("criterion_window_s", "3_600"),
            ("messages_per_node_per_day", "48.0"),
            ("work_start_s", "3_600"),
            ("work_end_s", "7_200"),
            ("schedule_jitter_s", "600"),
            ("home_clusters", "3"),
            ("work_clusters", "3"),
            ("cluster_radius_m", "40.0"),
        ]);
        let path = root.join(format!("{name}.toml"));
        std::fs::create_dir_all(&root).unwrap();
        std::fs::write(&path, text).unwrap();
        let status = std::process::Command::new(env!("CARGO_BIN_EXE_qrier-sim"))
            .arg(&path)
            .arg(root.join("out"))
            .status()
            .unwrap();
        assert!(status.success(), "workers = {workers}");
        let run = std::fs::read_dir(root.join("out").join(&name))
            .unwrap()
            .next()
            .unwrap()
            .unwrap()
            .path();
        let body = |file: &str| {
            let text = std::fs::read_to_string(run.join(file)).unwrap();
            text.lines().skip(1).collect::<Vec<_>>().join("\n")
        };
        let files = [
            "messages-5.csv",
            "messages-6.csv",
            "meetings-5.csv",
            "meetings-6.csv",
        ];
        let mut output: Vec<String> = files.iter().map(|file| body(file)).collect();
        output.push(body("criterion.md"));
        assert!(
            !run.join("part-5.txt").exists(),
            "частини дочірніх процесів прибрано"
        );
        outputs.push(output);
    }
    assert_eq!(outputs[0], outputs[1]);
}

/// Гістерезис зливає короткі виходи з радіуса: контактів не більше, ніж без нього, а між двома
/// контактами однієї пари проміжок довший за гістерезис (РС9 (а)).
#[test]
fn hysteresis_merges_short_gaps() {
    let without = parse(BASE);
    let with_gap = parse(&with(&[("hysteresis_s", "60")]));
    let a = trace::build(&without, &mut draw::stream(4, "mobility", 0));
    let b = trace::build(&with_gap, &mut draw::stream(4, "mobility", 0));
    assert!(
        b.contacts.len() < a.contacts.len(),
        "{} {}",
        b.contacts.len(),
        a.contacts.len()
    );
    let mut last: std::collections::BTreeMap<(u32, u32), u64> = std::collections::BTreeMap::new();
    for contact in &b.contacts {
        if let Some(end) = last.insert((contact.a, contact.b), contact.end) {
            assert!(contact.start - end > 60 - 1, "{contact:?} після {end}");
        }
    }
}

/// Сценарій із заданим слідом: ланцюг 0 → 1 → 2 → 3 → 4, джерело й адресат не зустрічаються.
fn chain(journal: &str) -> Scenario {
    let dir = std::env::temp_dir().join("qrier-sim-tests");
    let text = with(&[
        ("name", &format!("\"chain-{journal}\"")),
        ("nodes", "5"),
        ("duration_s", "4_000"),
        ("profiles_dir", &format!("{:?}", dir.display().to_string())),
        ("profile_file_bytes", "4_194_304"),
        ("journal", &format!("\"{journal}\"")),
        ("contacts_per_node", "0"),
        ("messages_per_node_per_day", "0.0"),
        ("criterion_messages", "1"),
        ("criterion_window_s", "50"),
        ("criterion_pairs", "1"),
    ]);
    let start = text.find("[mobility]").unwrap();
    let end = text.find("[radio]").unwrap();
    let script = "[mobility]\nmodel = \"script\"\n\n[mobility.script]\ncontacts = [[0, 1, 100, 400], [1, 2, 1000, 1300], [2, 3, 2000, 2300], [3, 4, 3000, 3300]]\npairs = [[0, 4]]\n\n";
    parse(&format!("{}{script}{}", &text[..start], &text[end..]))
}

/// V4: детермінований ланцюг. Повідомлення доходить рівно через трьох кур'єрів у момент останнього
/// контакту, а пряма зустріч пари не відбувалася.
#[test]
fn chain_of_three_couriers_delivers() {
    for journal in ["all", "criterion"] {
        let scenario = chain(journal);
        let trace = trace::build(&scenario, &mut draw::stream(1, "mobility", 0));
        assert_eq!(trace.contacts.len(), 4);
        let outcomes = Sim::new(&scenario, &trace, 1).unwrap().run().unwrap();
        let message = outcomes
            .messages
            .iter()
            .find(|m| m.kind == MessageKind::Criterion)
            .unwrap();
        assert_eq!((message.src, message.dst), (0, 4));
        assert_eq!(message.delivered, Some(3_000), "{journal}");
        assert_eq!(message.couriers, Some(3), "{journal}");
        assert!(!message.direct_contact && !message.pair_met_ever);
        assert_eq!(message.holders, Some(4), "джерело і три кур'єри");
        assert_eq!(outcomes.counters.copy_violations, 0);
        let c = criterion(&outcomes.messages, &outcomes.meetings, 604_800);
        assert_eq!((c.eligible, c.delivered), (1, 1));
        assert_eq!(c.couriers.get(&3), Some(&1));
    }
}

fn message(id: u32, created: u64, delivered: Option<u64>, direct: bool, met: bool) -> Message {
    Message {
        id,
        kind: MessageKind::Criterion,
        src: 0,
        dst: 1,
        created,
        body_len: 10,
        full_identity: false,
        bundle_id: Some([u8::try_from(id).unwrap(); 32]),
        delivered,
        couriers: delivered.map(|_| id % 4),
        direct_contact: direct,
        pair_met_ever: met,
        holders: delivered.map(|_| 5),
    }
}

/// Відбір постфактум, TTL і висновок дослівно.
#[test]
fn criterion_counts_only_messages_without_a_direct_contact() {
    let messages = [
        message(1, 0, Some(3_600), false, false),
        message(2, 0, None, false, true),
        message(3, 0, Some(60), true, true),
        message(4, 0, Some(700_000), false, false),
    ];
    let c = criterion(&messages, &[], 604_800);
    assert_eq!((c.sent, c.eligible, c.delivered), (4, 3, 1));
    assert_eq!(c.never_met, (2, 1));
    assert_eq!(c.latency_s, (Some(3_600), Some(3_600)));
    assert_eq!(c.holders, 5);
    let table = criterion_table(&[(1, c.clone()), (2, c)]);
    assert!(table.ends_with("Висновок: не досягнуто.\n"), "{table}");

    let good: Vec<Message> = (0..60)
        .map(|i| message(i, 0, (i < 55).then_some(100), false, false))
        .collect();
    let rows: Vec<(u64, _)> = (0..10)
        .map(|seed| (seed, criterion(&good, &[], 604_800)))
        .collect();
    let table = criterion_table(&rows);
    assert!(
        table.contains("Медіана доставки за зернами: 91.7 %"),
        "{table}"
    );
    assert!(table.ends_with("Висновок: досягнуто.\n"), "{table}");
    // Менше 50 відібраних на зерні: критерій не вважається досягнутим, навіть якщо частка висока.
    let few: Vec<Message> = good.iter().take(40).cloned().collect();
    let table = criterion_table(&[(1, criterion(&few, &[], 604_800))]);
    assert!(table.ends_with("Висновок: не досягнуто.\n"), "{table}");
}
