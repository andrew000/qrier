//! Що правило «лише своя підмережа» бачить на цій машині (ADR-0088, ревізія 3): власні підмережі, виключені
//! тунелі й адреси, які mDNS може анонсувати. Лише читає перелік інтерфейсів ОС — нічого не надсилає, сокетів
//! не відкриває.
//!
//! ```text
//! cargo run --locked -p qrier-transport-lan --example lan_rules
//! ```

#[cfg(not(target_os = "android"))]
fn main() {
    let rules = qrier_transport_lan::system_rules();
    println!("Власні підмережі (дозволено з'єднання):");
    for net in &rules.networks {
        println!("  {}/{}", net.addr, net.prefix);
    }
    println!("Тунелі (IPv4 /32 чи /31) — mDNS вимкнено, fe80 з цим scope заборонено:");
    for ip in &rules.muted_addrs {
        println!("  {ip}");
    }
    println!("  scope: {:?}", rules.muted_scopes);
    // mDNS анонсує адреси інтерфейсів, на яких він працює: не петлеві й не вимкнені транспортом.
    println!("Адреси, які mDNS може анонсувати (інтерфейси без тунелів і петлевих):");
    if let Ok(interfaces) = if_addrs::get_if_addrs() {
        for interface in interfaces {
            let ip = interface.ip();
            if !interface.is_loopback() && !interface.is_p2p() && !rules.muted_addrs.contains(&ip) {
                println!("  {ip} ({})", interface.index.unwrap_or(0));
            }
        }
    }
}

#[cfg(target_os = "android")]
fn main() {}
