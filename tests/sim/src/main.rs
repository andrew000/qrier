//! Точка входу симулятора: `qrier-sim <сценарій.toml> <каталог результатів> [--trace-only]`.
//!
//! Commit і версію компілятора передає рецепт `just sim` через `QRIER_COMMIT` і `QRIER_RUSTC`:
//! `build.rs` не читає середовища (`AGENTS.md` §6).

#![forbid(unsafe_code)]

use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use qrier_sim::draw;
use qrier_sim::engine::Sim;
use qrier_sim::report::{
    Header, criterion, criterion_table, hex, meetings_csv, messages_csv, spread, summary,
    timings_csv,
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

    let mut criteria = Vec::new();
    for &seed in &scenario.run.seeds {
        let clock = Instant::now();
        let trace = trace::build(&scenario, &mut draw::stream(seed, "mobility", 0));
        let trace_ms = clock.elapsed().as_millis();
        let header = Header {
            scenario: scenario.run.name.clone(),
            seed,
            commit: commit.clone(),
            rustc: rustc.clone(),
            scenario_hash: scenario_hash.clone(),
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
        if trace_only {
            continue;
        }
        let clock = Instant::now();
        let sim = Sim::new(&scenario, &trace, seed).map_err(|error| error.to_string())?;
        let outcomes = sim.run().map_err(|error| error.to_string())?;
        criteria.push((
            seed,
            criterion(
                &outcomes.messages,
                &outcomes.meetings,
                u64::from(scenario.node.direct_ttl),
            ),
        ));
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
