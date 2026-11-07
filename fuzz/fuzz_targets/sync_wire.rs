//! Розбір повідомлень протоколу зустрічі: будь-які байти без паніки, а прийняте кодується назад у
//! той самий вхід. Отже, кожне значення має рівно одне кодування.

#![no_main]

use libfuzzer_sys::fuzz_target;
use qrier_sync::{Filter, Message, RECIPIENT_HASHES};

fuzz_target!(|bytes: &[u8]| {
    let Ok(message) = Message::decode(bytes) else {
        return;
    };
    assert_eq!(message.encode().unwrap(), bytes);
    if let Message::Hello(hello) = message {
        // Прийняте розбором має проходити й перевірку фільтра, бо сесія покладається на обидві.
        let filter = Filter::parse(hello.filter_salt, hello.filter, RECIPIENT_HASHES).unwrap();
        assert!(Filter::has_half_weight(filter.bits()));
    }
});
