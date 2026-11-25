//! Точка входу симулятора: `qrier-sim <сценарій.toml> <каталог результатів> [--trace-only] [--workers N]`.
//!
//! Commit і версію компілятора передає рецепт `just sim` через `QRIER_COMMIT` і `QRIER_RUSTC`:
//! `build.rs` не читає середовища (`AGENTS.md` §6).

#![forbid(unsafe_code)]

use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use qrier_crypto::hash::tagged;
use qrier_sim::draw;
use qrier_sim::engine::Sim;
use qrier_sim::report::{
    Criterion, Header, criterion, criterion_table, hex, meetings_csv, messages_csv, snapshots_csv,
    spread, summary, timings_csv,
};
use qrier_sim::scenario::Scenario;
use qrier_sim::trace;

/// Час UTC у вигляді `YYYYMMDDTHHMMSSZ` без сторонніх крейтів: алгоритм цивільної дати за днями.
fn stamp(unix: u64) -> String {
    let days = i64::try_from(unix / 86_400).unwrap_or(0);
    let rest = unix % 86_400;
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    format!(
        "{year:04}{month:02}{day:02}T{:02}{:02}{:02}Z",
        rest / 3_600,
        rest % 3_600 / 60,
        rest % 60
    )
}

/// Стала random waypoint з рівняння (15), лема 4 [Ref 66]: `λ ≈ 2ω·r·E[V*] / L²` за `r ≪ L`.
const RWP_OMEGA: f64 = 1.3683;

/// V1: частота контактів пари в сліді проти теорії [Ref 66] з `E[V*]`, виміряною в тому самому сліді.
fn v1_line(scenario: &Scenario, trace: &trace::Trace, speed: f64) -> String {
    // Кількості вузлів і контактів та тривалість точно подаються в f64.
    #[allow(clippy::cast_precision_loss)]
    let (nodes, contacts, duration) = (
        scenario.nodes as f64,
        trace.contacts.len() as f64,
        scenario.run.duration_s as f64,
    );
    let pairs = nodes * (nodes - 1.0) / 2.0;
    let measured = contacts / (pairs * duration);
    let side = scenario.area.side_m;
    let theory = 2.0 * RWP_OMEGA * scenario.radio.range_m * speed / (side * side);
    format!(
        "v1 mean_relative_speed_mps={speed:.4} rate_measured={measured:.4e} rate_theory={theory:.4e} deviation_percent={:.1}",
        (measured / theory - 1.0) * 100.0
    )
}

fn write(path: &Path, text: &str) -> Result<(), String> {
    fs::write(path, text).map_err(|error| format!("{}: {error}", path.display()))
}

/// Внутрішній режим дочірнього процесу одного зерна: `--seed-of <каталог прогону> <зерно>`.
const CHILD_FLAG: &str = "--seed-of";

const USAGE: &str =
    "використання: qrier-sim <сценарій.toml> <каталог результатів> [--trace-only] [--workers N]";

fn run(args: &[String]) -> Result<(), String> {
    match args {
        [flag, dir, seed] if flag == CHILD_FLAG => run_child(Path::new(dir), seed, false),
        [flag, dir, seed, trace] if flag == CHILD_FLAG && trace == "--trace-only" => {
            run_child(Path::new(dir), seed, true)
        }
        [scenario, out, flags @ ..] if !scenario.starts_with("--") => {
            let (trace_only, workers) = parse_flags(flags)?;
            run_all(scenario, out, trace_only, workers)
        }
        _ => Err(USAGE.to_owned()),
    }
}

/// Прапорці батьківського процесу: `--trace-only` і `--workers N`. Кількість процесів перекриває
/// `run.workers` сценарію, але не входить у `scenario_sha256`: від неї не залежать ні слід, ні
/// результати (тест `workers_do_not_change_the_results`), тож той самий файл сценарію лишається тим
/// самим прогоном.
fn parse_flags(flags: &[String]) -> Result<(bool, Option<usize>), String> {
    let mut trace_only = false;
    let mut workers = None;
    let mut rest = flags.iter();
    while let Some(flag) = rest.next() {
        match flag.as_str() {
            "--trace-only" if !trace_only => trace_only = true,
            "--workers" if workers.is_none() => {
                let count = rest
                    .next()
                    .and_then(|value| value.parse::<usize>().ok())
                    .filter(|&count| count > 0)
                    .ok_or_else(|| format!("--workers: потрібне ціле число > 0; {USAGE}"))?;
                workers = Some(count);
            }
            _ => return Err(USAGE.to_owned()),
        }
    }
    Ok((trace_only, workers))
}

/// Мітка хешу тексту сценарію (тегований SHA-256, ADR-0001; до 2026-11-25 — BLAKE3).
const SCENARIO_LABEL: &str = "qrier-sim 2026-11-25 scenario v1";

/// Сценарій із тексту, тегований SHA-256 тексту, commit і rustc з оточення рецепта.
fn load(text: &str, origin: &str) -> Result<(Scenario, String, String, String), String> {
    let scenario = Scenario::parse(text).map_err(|error| format!("{origin}: {error}"))?;
    let hash = hex(&tagged(SCENARIO_LABEL, &[text.as_bytes()]));
    let commit = std::env::var("QRIER_COMMIT").unwrap_or_else(|_| "unknown".to_owned());
    let rustc = std::env::var("QRIER_RUSTC").unwrap_or_else(|_| "unknown".to_owned());
    Ok((scenario, hash, commit, rustc))
}

/// Дочірній процес: одне зерно в уже створеному каталозі прогону зі сценарієм `scenario.toml`.
/// Рядки manifest і критерій лягають у `part-<зерно>.txt` для батьківського процесу.
fn run_child(dir: &Path, seed: &str, trace_only: bool) -> Result<(), String> {
    let seed: u64 = seed
        .parse()
        .map_err(|_| format!("{CHILD_FLAG}: зерно {seed:?}"))?;
    let path = dir.join("scenario.toml");
    let text = fs::read_to_string(&path).map_err(|error| format!("{}: {error}", path.display()))?;
    let (scenario, scenario_hash, commit, rustc) = load(&text, &path.display().to_string())?;
    let context = Context {
        scenario: &scenario,
        commit: &commit,
        rustc: &rustc,
        scenario_hash: &scenario_hash,
        out: dir,
        trace_only,
    };
    let result = run_seed(&context, seed)?;
    let mut part = result.manifest;
    if let Some((_, criterion)) = result.criterion {
        part.push_str(&criterion.to_line());
        part.push('\n');
    }
    write(&dir.join(format!("part-{seed}.txt")), &part)
}

/// Запускає зерна в `workers` дочірніх процесах і чекає всіх. Процеси, а не потоки: SQLCipher з
/// `cipher_memory_security` викликає `mlock` і `munlock` на кожне виділення, а ці виклики беруть
/// замок адресного простору всього процесу, тож потоки одного процесу чекають один одного.
fn run_children(
    out: &Path,
    seeds: &[u64],
    workers: usize,
    trace_only: bool,
) -> Result<Vec<SeedResult>, String> {
    let exe = std::env::current_exe().map_err(|error| format!("current_exe: {error}"))?;
    let mut pending = seeds.iter().copied();
    let mut running: Vec<(u64, std::process::Child)> = Vec::new();
    let mut failed = None;
    loop {
        while failed.is_none() && running.len() < workers {
            let Some(seed) = pending.next() else { break };
            let mut command = std::process::Command::new(&exe);
            command.arg(CHILD_FLAG).arg(out).arg(seed.to_string());
            if trace_only {
                command.arg("--trace-only");
            }
            let child = command
                .spawn()
                .map_err(|error| format!("зерно {seed}: {error}"))?;
            running.push((seed, child));
        }
        if running.is_empty() {
            break;
        }
        let mut index = 0;
        while index < running.len() {
            let status = running[index]
                .1
                .try_wait()
                .map_err(|error| format!("зерно {}: {error}", running[index].0))?;
            match status {
                Some(status) => {
                    let (seed, _) = running.swap_remove(index);
                    if !status.success() && failed.is_none() {
                        failed = Some(format!("зерно {seed}: дочірній процес {status}"));
                    }
                }
                None => index += 1,
            }
        }
        std::thread::sleep(std::time::Duration::from_millis(200));
    }
    if let Some(message) = failed {
        return Err(message);
    }
    let mut results = Vec::new();
    for &seed in seeds {
        let path = out.join(format!("part-{seed}.txt"));
        let text =
            fs::read_to_string(&path).map_err(|error| format!("{}: {error}", path.display()))?;
        let mut result = SeedResult {
            manifest: String::new(),
            criterion: None,
        };
        for line in text.lines() {
            if line.starts_with("criterion ") {
                let criterion = Criterion::from_line(line)
                    .ok_or_else(|| format!("{}: рядок критерію", path.display()))?;
                result.criterion = Some((seed, criterion));
            } else {
                result.manifest.push_str(line);
                result.manifest.push('\n');
            }
        }
        fs::remove_file(&path).map_err(|error| format!("{}: {error}", path.display()))?;
        results.push(result);
    }
    Ok(results)
}

fn run_all(
    scenario_path: &str,
    out_root: &str,
    trace_only: bool,
    workers: Option<usize>,
) -> Result<(), String> {
    let text =
        fs::read_to_string(scenario_path).map_err(|error| format!("{scenario_path}: {error}"))?;
    let (scenario, scenario_hash, commit, rustc) = load(&text, scenario_path)?;
    let started = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| "системний годинник раніше за 1970 рік".to_owned())?
        .as_secs();
    let short: String = commit.chars().take(7).collect();
    let mode = if trace_only { "trace" } else { "run" };
    let out: PathBuf = Path::new(out_root)
        .join(&scenario.run.name)
        .join(format!("{mode}-{short}-{}", stamp(started)));
    fs::create_dir_all(&out).map_err(|error| format!("{}: {error}", out.display()))?;
    write(&out.join("scenario.toml"), &text)?;
    // Одне зерно за раз — у цьому процесі (так його бачить і perf); інакше — дочірні процеси.
    let workers = workers
        .unwrap_or(scenario.run.workers)
        .min(scenario.run.seeds.len());
    let mut manifest = format!(
        "# scenario={} commit={commit} rustc={rustc} scenario_sha256={scenario_hash} started={} workers={workers}\n",
        scenario.run.name,
        stamp(started)
    );

    let context = Context {
        scenario: &scenario,
        commit: &commit,
        rustc: &rustc,
        scenario_hash: &scenario_hash,
        out: &out,
        trace_only,
    };
    // Результати збираються за порядком зерен у файлі сценарію.
    let results = if workers == 1 {
        scenario
            .run
            .seeds
            .iter()
            .map(|&seed| run_seed(&context, seed))
            .collect::<Result<Vec<_>, _>>()?
    } else {
        run_children(&out, &scenario.run.seeds, workers, trace_only)?
    };
    let mut criteria = Vec::new();
    for seed in results {
        manifest.push_str(&seed.manifest);
        criteria.extend(seed.criterion);
    }
    write(&out.join("manifest.txt"), &manifest)?;
    if !trace_only && scenario.traffic.criterion_messages > 0 {
        let table = format!(
            "# scenario={} commit={commit} rustc={rustc} scenario_sha256={scenario_hash}\n\n{}",
            scenario.run.name,
            criterion_table(&criteria)
        );
        print!("{table}");
        write(&out.join("criterion.md"), &table)?;
    }
    println!("результати: {}", out.display());
    Ok(())
}

/// Спільне для всіх зерен одного прогону.
struct Context<'a> {
    scenario: &'a Scenario,
    commit: &'a str,
    rustc: &'a str,
    scenario_hash: &'a str,
    out: &'a Path,
    trace_only: bool,
}

/// Результат одного зерна: рядки manifest і, якщо був прогін, підсумок критерію.
struct SeedResult {
    manifest: String,
    criterion: Option<(u64, Criterion)>,
}

fn run_seed(context: &Context<'_>, seed: u64) -> Result<SeedResult, String> {
    let Context {
        scenario,
        commit,
        rustc,
        scenario_hash,
        out,
        trace_only,
    } = *context;
    let mut manifest = String::new();
    {
        let clock = Instant::now();
        let trace = trace::build_with(
            scenario,
            &mut draw::stream(seed, "mobility", 0),
            &mut draw::stream(seed, "spammers", 0),
        );
        let trace_ms = clock.elapsed().as_millis();
        let header = Header {
            scenario: scenario.run.name.clone(),
            seed,
            commit: commit.to_owned(),
            rustc: rustc.to_owned(),
            scenario_hash: scenario_hash.to_owned(),
            trace_hash: hex(&trace.hash),
        };
        let remeet = scenario.radio.remeet_every_s;
        let attempts: u64 = trace
            .contacts
            .iter()
            .map(|contact| contact.duration().div_ceil(remeet))
            .sum();
        let (_, p50, p95, max) = spread(trace.contacts.iter().map(trace::Contact::duration));
        let pairs = trace
            .contacts
            .iter()
            .map(|contact| (contact.a, contact.b))
            .collect::<std::collections::BTreeSet<_>>()
            .len();
        let line = format!(
            "seed={seed} trace_sha256={} contacts={} pairs={pairs} meeting_attempts={attempts} contact_s_p50={} contact_s_p95={} contact_s_max={} trace_ms={trace_ms}",
            header.trace_hash,
            trace.contacts.len(),
            p50.unwrap_or(0),
            p95.unwrap_or(0),
            max.unwrap_or(0),
        );
        println!("{line}");
        manifest.push_str(&line);
        manifest.push('\n');
        if let Some(honest) = trace.honest_hash {
            // Слід лише чесних вузлів (S5): має збігтися з `trace_sha256` того самого зерна в S1.
            let honest = format!("seed={seed} trace_sha256_honest={}", hex(&honest));
            println!("{honest}");
            manifest.push_str(&honest);
            manifest.push('\n');
        }
        if let Some(speed) = trace.mean_relative_speed {
            let v1 = v1_line(scenario, &trace, speed);
            println!("{v1}");
            manifest.push_str(&v1);
            manifest.push('\n');
        }
        if trace_only {
            return Ok(SeedResult {
                manifest,
                criterion: None,
            });
        }
        let clock = Instant::now();
        let sim = Sim::new(scenario, &trace, seed).map_err(|error| error.to_string())?;
        let outcomes = sim.run().map_err(|error| error.to_string())?;
        let result = (
            seed,
            criterion(
                &outcomes.messages,
                &outcomes.meetings,
                u64::from(scenario.node.direct_ttl),
            ),
        );
        let run_ms = clock.elapsed().as_millis();
        let text = summary(&header, &trace, &outcomes);
        print!("{text}");
        println!("прогін зерна: {run_ms} мс");
        write(&out.join(format!("summary-{seed}.txt")), &text)?;
        write(
            &out.join(format!("messages-{seed}.csv")),
            &messages_csv(&header, &outcomes.messages),
        )?;
        write(
            &out.join(format!("meetings-{seed}.csv")),
            &meetings_csv(&header, &outcomes.meetings),
        )?;
        write(
            &out.join(format!("timing-{seed}.csv")),
            &timings_csv(&header, &outcomes.timings),
        )?;
        if !outcomes.snapshots.is_empty() {
            write(
                &out.join(format!("snapshots-{seed}.csv")),
                &snapshots_csv(&header, &outcomes.snapshots),
            )?;
        }
        manifest.push_str(&format!("seed={seed} run_ms={run_ms}\n"));
        Ok(SeedResult {
            manifest,
            criterion: Some(result),
        })
    }
}

fn main() -> ExitCode {
    // Захист пам'яті SQLCipher не впливає на дані, а `mlock` і `munlock` на кожне виділення були
    // більшою частиною часу зустрічі (знахідка №5): у симуляторі він вимкнений для всього процесу.
    // Продукт цього перемикача не має (фіча `test-support`).
    qrier_store::set_memory_security(false);
    let args: Vec<String> = std::env::args().skip(1).collect();
    match run(&args) {
        Ok(()) => ExitCode::SUCCESS,
        Err(message) => {
            eprintln!("{message}");
            ExitCode::FAILURE
        }
    }
}
