//! Точка входу симулятора: `qrier-sim <сценарій.toml> <каталог результатів> [--trace-only]`.
//!
//! Commit і версію компілятора передає рецепт `just sim` через `QRIER_COMMIT` і `QRIER_RUSTC`:
//! `build.rs` не читає середовища (`AGENTS.md` §6).

#![forbid(unsafe_code)]

use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use qrier_sim::draw;
use qrier_sim::engine::Sim;
use qrier_sim::report::{
    Criterion, Header, criterion, criterion_table, hex, meetings_csv, messages_csv, spread,
    summary, timings_csv,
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

fn run(args: &[String]) -> Result<(), String> {
    let (scenario_path, out_root, trace_only) = match args {
        [scenario, out] => (scenario, out, false),
        [scenario, out, flag] if flag == "--trace-only" => (scenario, out, true),
        _ => {
            return Err(
                "використання: qrier-sim <сценарій.toml> <каталог результатів> [--trace-only]"
                    .to_owned(),
            );
        }
    };
    let text =
        fs::read_to_string(scenario_path).map_err(|error| format!("{scenario_path}: {error}"))?;
    let scenario = Scenario::parse(&text).map_err(|error| format!("{scenario_path}: {error}"))?;
    let commit = std::env::var("QRIER_COMMIT").unwrap_or_else(|_| "unknown".to_owned());
    let rustc = std::env::var("QRIER_RUSTC").unwrap_or_else(|_| "unknown".to_owned());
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
    let scenario_hash = hex(blake3::hash(text.as_bytes()).as_bytes());
    let mut manifest = format!(
        "# scenario={} commit={commit} rustc={rustc} scenario_blake3={scenario_hash} started={}\n",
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
    // Зерна розбирають потоки з одного лічильника; результати збираються за порядком зерен у файлі.
    let next = AtomicUsize::new(0);
    let workers = scenario.run.workers.min(scenario.run.seeds.len());
    let mut results: Vec<(usize, Result<SeedResult, String>)> = std::thread::scope(|scope| {
        let handles: Vec<_> = (0..workers)
            .map(|_| {
                scope.spawn(|| {
                    let mut done = Vec::new();
                    loop {
                        let index = next.fetch_add(1, Ordering::Relaxed);
                        let Some(&seed) = context.scenario.run.seeds.get(index) else {
                            return done;
                        };
                        let result = run_seed(&context, seed);
                        let failed = result.is_err();
                        done.push((index, result));
                        if failed {
                            return done;
                        }
                    }
                })
            })
            .collect();
        handles
            .into_iter()
            .flat_map(|handle| handle.join().unwrap_or_default())
            .collect()
    });
    results.sort_by_key(|(index, _)| *index);
    let complete = results.len() == scenario.run.seeds.len();
    let mut criteria = Vec::new();
    for (_, result) in results {
        let seed = result?;
        manifest.push_str(&seed.manifest);
        criteria.extend(seed.criterion);
    }
    if !complete {
        return Err("потік зерна завершився аварійно".to_owned());
    }
    write(&out.join("manifest.txt"), &manifest)?;
    if !trace_only && scenario.traffic.criterion_messages > 0 {
        let table = format!(
            "# scenario={} commit={commit} rustc={rustc} scenario_blake3={scenario_hash}\n\n{}",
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
        let trace = trace::build(scenario, &mut draw::stream(seed, "mobility", 0));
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
            "seed={seed} trace_blake3={} contacts={} pairs={pairs} meeting_attempts={attempts} contact_s_p50={} contact_s_p95={} contact_s_max={} trace_ms={trace_ms}",
            header.trace_hash,
            trace.contacts.len(),
            p50.unwrap_or(0),
            p95.unwrap_or(0),
            max.unwrap_or(0),
        );
        println!("{line}");
        manifest.push_str(&line);
        manifest.push('\n');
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
        manifest.push_str(&format!("seed={seed} run_ms={run_ms}\n"));
        Ok(SeedResult {
            manifest,
            criterion: Some(result),
        })
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match run(&args) {
        Ok(()) => ExitCode::SUCCESS,
        Err(message) => {
            eprintln!("{message}");
            ExitCode::FAILURE
        }
    }
}
