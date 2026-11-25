//! Анонс LAN із мережі (ADR-0069): будь-яке повне ім'я й значення версії без паніки; прийняте ім'я
//! будується назад у той самий рядок, тобто має рівно одне написання. Байти `PeerAddr` без паніки, а
//! прийняті адреси кодуються назад у ті самі байти, якщо вони вже впорядковані.

#![no_main]

use libfuzzer_sys::fuzz_target;
use qrier_transport::PeerAddr;
use qrier_transport_lan::{
    TRANSPORT_ID, decode, encode, full_name, parse_full_name, version_matches,
};

fuzz_target!(|bytes: &[u8]| {
    if let Ok(text) = core::str::from_utf8(bytes) {
        if let Some(ephemeral) = parse_full_name(text) {
            assert_eq!(full_name(&ephemeral), text);
        }
        assert_eq!(version_matches(Some(text)), text == "1");
    }
    let addr = PeerAddr::new(TRANSPORT_ID, bytes.to_vec());
    if let Ok(sockets) = decode(&addr) {
        assert!(!sockets.is_empty());
        let again = decode(&encode(&sockets)).unwrap();
        let mut sorted = sockets.clone();
        sorted.sort_by_key(|socket| (socket.is_ipv6(), *socket));
        sorted.dedup();
        assert_eq!(again, sorted);
    }
});
