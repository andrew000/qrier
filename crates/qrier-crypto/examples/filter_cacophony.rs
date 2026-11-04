//! Лишає у файлі векторів cacophony лише патерни, які використовує Qrier.
//!
//! Запускається зі скрипта `tests/vectors/fetch.sh`.
//!
//! Використання: `filter_cacophony <вхід.txt> <вихід.json>`.

use std::error::Error;
use std::{env, fs};

use serde_json::{Value, json};

const PROTOCOLS: [&str; 2] = [
    "Noise_XX_25519_ChaChaPoly_BLAKE2s",
    "Noise_IK_25519_ChaChaPoly_BLAKE2s",
];

fn main() -> Result<(), Box<dyn Error>> {
    let args: Vec<String> = env::args().skip(1).collect();
    let [input, output] = args.as_slice() else {
        return Err("очікуються аргументи: <вхід.txt> <вихід.json>".into());
    };

    let document: Value = serde_json::from_str(&fs::read_to_string(input)?)?;
    let vectors: Vec<&Value> = document["vectors"]
        .as_array()
        .ok_or("у файлі немає vectors")?
        .iter()
        .filter(|vector| {
            vector["protocol_name"]
                .as_str()
                .is_some_and(|name| PROTOCOLS.contains(&name))
        })
        .collect();
    if vectors.len() != PROTOCOLS.len() {
        return Err(format!("очікувалося {} векторів", PROTOCOLS.len()).into());
    }
    fs::write(
        output,
        serde_json::to_string_pretty(&json!({ "vectors": vectors }))? + "\n",
    )?;
    Ok(())
}
