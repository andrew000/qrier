//! Точка входу `qrier-cli`: аргументи, системний час, системна випадковість і стандартні потоки.
//! Команди описано в `qrier_cli::app`.

#![forbid(unsafe_code)]

use std::io::{self, IsTerminal, Write};
use std::process::ExitCode;
use std::time::{SystemTime, UNIX_EPOCH};

use qrier_cli::app::{CliError, Env, run, usage};
use rand_core::UnwrapErr;

fn main() -> ExitCode {
    // Паніка — звичайний вихід, а не аварія ОС; на Linux ще й без core dump нативного падіння (ADR-0100).
    qrier_core::crash::harden_process();
    let args: Vec<String> = std::env::args().skip(1).collect();
    let Ok(since_epoch) = SystemTime::now().duration_since(UNIX_EPOCH) else {
        eprintln!("системний годинник раніше за 1970 рік");
        return ExitCode::FAILURE;
    };
    let mut rng = UnwrapErr(getrandom::SysRng);
    let mut second_rng = UnwrapErr(getrandom::SysRng);
    let stdin = io::stdin();
    // `BufReader` над `Stdin`, а не `StdinLock`: ввід `run` читає окремий потік (`Env::input` — `Send`).
    let mut input = io::BufReader::new(io::stdin());
    let stdout = io::stdout();
    let mut out = stdout.lock();
    // Підказка PIN лише для людини за терміналом і в stderr: конвеєр і вивід команд не змінюються.
    let mut stderr = io::stderr();
    let prompt: Option<&mut dyn Write> = if stdin.is_terminal() {
        Some(&mut stderr)
    } else {
        None
    };
    let mut env = Env {
        now: since_epoch.as_secs(),
        rng: &mut rng,
        second_rng: &mut second_rng,
        input: &mut input,
        out: &mut out,
        prompt,
    };
    let result = run(&args, &mut env, || UnwrapErr(getrandom::SysRng));
    let _ = out.flush();
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(CliError::Usage(text)) => {
            eprintln!("{text}");
            if text != usage() {
                eprintln!("{}", usage());
            }
            ExitCode::from(2)
        }
        Err(error) => {
            eprintln!("помилка: {error}");
            ExitCode::FAILURE
        }
    }
}
