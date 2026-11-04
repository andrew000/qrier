//! Лишає у файлі ACVP лише групи потрібного набору параметрів.
//!
//! Режими preHash та externalMu відкидаються, бо `qrier-crypto` їх не використовує.
//! Запускається зі скрипта `tests/vectors/fetch.sh`.
//!
//! Використання: `filter_acvp <вхід.json> <вихід.json> <parameterSet>`.

use std::error::Error;
use std::{env, fs};

use serde_json::Value;

fn main() -> Result<(), Box<dyn Error>> {
    let args: Vec<String> = env::args().skip(1).collect();
    let [input, output, parameter_set] = args.as_slice() else {
        return Err("очікуються аргументи: <вхід.json> <вихід.json> <parameterSet>".into());
    };

    let mut document: Value = serde_json::from_str(&fs::read_to_string(input)?)?;
    let groups = document["testGroups"]
        .as_array_mut()
        .ok_or("у файлі немає testGroups")?;
    groups.retain(|group| {
        group["parameterSet"] == parameter_set.as_str()
            && group["preHash"] != "preHash"
            && group["externalMu"] != true
    });
    if groups.is_empty() {
        return Err(format!("немає груп для {parameter_set}").into());
    }
    fs::write(output, serde_json::to_string(&document)? + "\n")?;
    Ok(())
}
