//! Лінк: рукостискання Noise і PQ-rekey без вводу-виводу.
//!
//! Noise дає шифрування під класичним ключем. Далі один обмін гібридним KEM (ADR-0037): ініціатор
//! надсилає ефемерний ключ, відповідач ciphertext, і обидва напрямки переходять на ключі, виведені з
//! `HKDF(salt = handshake_hash, ikm = ss)` (ADR-0015; рішення власника 2026-11-25). Відповідач міняє ключі одразу після запису `PqResp`, ініціатор
//! одразу після читання, а до цього ініціатор нічого не надсилає. Тому наступне повідомлення кожної
//! сторони вже йде під новим ключем, а `PqResp` ще під старим.

use qrier_crypto::kdf::hkdf;
use qrier_crypto::{
    CryptoError, HybridCiphertext, HybridKemPublicKey, HybridKemSecretKey, InitiatorPattern,
    LinkKey, NoiseHandshake, NoisePrologue, NoiseTransport, ResponderPattern, SharedSecret,
};
use rand_core::CryptoRng;
use zeroize::Zeroizing;

use crate::SyncError;
use crate::framing::MAX_NOISE_MESSAGE;
use crate::wire::Message;

/// Версія протокола зустрічі. Входить до `prologue`, тому розбіжність дає збій рукостискання. Версія 2 —
/// Noise на SHA-256, X-Wing і HKDF (рішення власника 2026-11-25); з вузлом версії 1 рукостискання не
/// вдається.
pub const PROTOCOL_VERSION: u16 = 2;

const CONTEXT_I2R: &str = "qrier 2026-11-25 link-i2r v1";
const CONTEXT_R2I: &str = "qrier 2026-11-25 link-r2i v1";
const CONTEXT_BINDING: &str = "qrier 2026-11-25 link-binding v1";

/// `HKDF(salt = handshake_hash, ikm = ss, info = context)`, 32 байти.
fn link_key(handshake_hash: &[u8; 32], ss: &SharedSecret, context: &str) -> Zeroizing<[u8; 32]> {
    let mut key = Zeroizing::new([0u8; 32]);
    hkdf(
        handshake_hash,
        &[ss.as_bytes()],
        &[context.as_bytes()],
        &mut key[..],
    );
    key
}

/// Роль у зустрічі.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Role {
    /// Починає рукостискання.
    Initiator,
    /// Відповідає.
    Responder,
}

/// Ключі після PQ-rekey.
pub struct LinkKeys {
    /// Шифрує трафік ініціатора.
    pub initiator: Zeroizing<[u8; 32]>,
    /// Шифрує трафік відповідача.
    pub responder: Zeroizing<[u8; 32]>,
    /// Прив'язує розкриття контакту до цього лінка.
    pub binding: Zeroizing<[u8; 32]>,
}

/// Виводить ключі після PQ-rekey: `HKDF(salt = handshake_hash, ikm = ss, info = мітка)`. `ss` — секрет X-Wing
/// (ADR-0002); хеш рукостискання прив'язує ключі до цього лінка.
#[must_use]
pub fn derive_link_keys(handshake_hash: &[u8; 32], ss: &SharedSecret) -> LinkKeys {
    LinkKeys {
        initiator: link_key(handshake_hash, ss, CONTEXT_I2R),
        responder: link_key(handshake_hash, ss, CONTEXT_R2I),
        binding: link_key(handshake_hash, ss, CONTEXT_BINDING),
    }
}

enum State {
    /// Рукостискання триває. `turn` рахує вже оброблені повідомлення: парні пише ініціатор.
    Handshake {
        handshake: Box<NoiseHandshake>,
        turn: u32,
    },
    /// Рукостискання завершено, ключі ще класичні.
    Classical {
        transport: Box<NoiseTransport>,
        /// Секрет ефемерного KEM ініціатора, поки він чекає `PqResp`.
        kem: Option<Box<HybridKemSecretKey>>,
    },
    /// Rekey виконано.
    Rekeyed {
        transport: Box<NoiseTransport>,
        binding: Zeroizing<[u8; 32]>,
    },
    /// Після збою Noise рукостискання продовжити неможливо.
    Broken,
}

/// Лінк однієї зустрічі.
pub(crate) struct Link {
    role: Role,
    state: State,
}

impl Link {
    pub(crate) fn new(role: Role, key: &LinkKey, transport_id: u16) -> Result<Self, SyncError> {
        let prologue = NoisePrologue {
            protocol_version: PROTOCOL_VERSION,
            transport_id,
        };
        let handshake = match role {
            Role::Initiator => NoiseHandshake::initiator(InitiatorPattern::Xx, key, prologue),
            Role::Responder => NoiseHandshake::responder(ResponderPattern::Xx, key, prologue),
        }
        .map_err(SyncError::Crypto)?;
        Ok(Self {
            role,
            state: State::Handshake {
                handshake: Box::new(handshake),
                turn: 0,
            },
        })
    }

    #[cfg(test)]
    pub(crate) const fn is_rekeyed(&self) -> bool {
        matches!(self.state, State::Rekeyed { .. })
    }

    #[cfg(test)]
    pub(crate) const fn is_handshaking(&self) -> bool {
        matches!(self.state, State::Handshake { .. })
    }

    /// Чи можна ще надіслати зашифроване повідомлення.
    pub(crate) const fn has_transport(&self) -> bool {
        matches!(self.state, State::Classical { .. } | State::Rekeyed { .. })
    }

    /// Ключ прив'язки до лінка: є лише після rekey.
    pub(crate) fn binding(&self) -> Option<&[u8; 32]> {
        match &self.state {
            State::Rekeyed { binding, .. } => Some(binding),
            _ => None,
        }
    }

    const fn our_turn(&self, turn: u32) -> bool {
        match self.role {
            Role::Initiator => turn.is_multiple_of(2),
            Role::Responder => !turn.is_multiple_of(2),
        }
    }

    /// Наступне повідомлення рукостискання, якщо черга цієї сторони.
    pub(crate) fn write_handshake(&mut self) -> Result<Option<Vec<u8>>, SyncError> {
        let State::Handshake { handshake, turn } = &self.state else {
            return Ok(None);
        };
        if !self.our_turn(*turn) || handshake.is_finished() {
            return Ok(None);
        }
        let State::Handshake { handshake, turn } = &mut self.state else {
            return Ok(None);
        };
        let mut out = vec![0u8; MAX_NOISE_MESSAGE];
        let written = handshake
            .write_message(&[], &mut out)
            .map_err(SyncError::Crypto)?;
        out.truncate(written);
        *turn += 1;
        Ok(Some(out))
    }

    /// Читає повідомлення рукостискання. Будь-яка помилка остаточна: Noise не дозволяє повторити
    /// крок того самого стану.
    pub(crate) fn read_handshake(&mut self, message: &[u8]) -> Result<(), SyncError> {
        let State::Handshake { handshake, turn } = &mut self.state else {
            return Err(SyncError::Protocol);
        };
        let mut payload = vec![0u8; MAX_NOISE_MESSAGE];
        match handshake.read_message(message, &mut payload) {
            Ok(0) => {
                *turn += 1;
                Ok(())
            }
            // Payload рукостискання порожні: інше кодування того самого не допускається.
            Ok(_) => {
                self.state = State::Broken;
                Err(SyncError::Malformed)
            }
            Err(error) => {
                self.state = State::Broken;
                Err(SyncError::Crypto(error))
            }
        }
    }

    /// Якщо рукостискання завершено, переходить на транспорт. Повертає, чи перехід стався зараз.
    pub(crate) fn finish_handshake(&mut self) -> Result<bool, SyncError> {
        let State::Handshake { handshake, .. } = &self.state else {
            return Ok(false);
        };
        if !handshake.is_finished() {
            return Ok(false);
        }
        let State::Handshake { handshake, .. } = core::mem::replace(&mut self.state, State::Broken)
        else {
            return Err(SyncError::Protocol);
        };
        let transport = handshake.into_transport().map_err(SyncError::Crypto)?;
        self.state = State::Classical {
            transport: Box::new(transport),
            kem: None,
        };
        Ok(true)
    }

    /// Ініціатор: новий ефемерний ключ KEM і повідомлення `PqInit`.
    pub(crate) fn start_rekey<R: CryptoRng + ?Sized>(
        &mut self,
        rng: &mut R,
    ) -> Result<Vec<u8>, SyncError> {
        let State::Classical { kem, .. } = &mut self.state else {
            return Err(SyncError::Protocol);
        };
        if self.role != Role::Initiator || kem.is_some() {
            return Err(SyncError::Protocol);
        }
        let secret = HybridKemSecretKey::generate(rng);
        let ek = secret.public_key().to_bytes();
        *kem = Some(Box::new(secret));
        Message::PqInit { ek: &ek }.encode()
    }

    /// Відповідач: інкапсулює ключ, шифрує `PqResp` ще старим ключем і одразу міняє ключі.
    pub(crate) fn answer_rekey<R: CryptoRng + ?Sized>(
        &mut self,
        ek: &[u8],
        rng: &mut R,
    ) -> Result<Vec<u8>, SyncError> {
        if self.role != Role::Responder {
            return Err(SyncError::Malformed);
        }
        let ek = HybridKemPublicKey::from_bytes(ek).map_err(|_| SyncError::Malformed)?;
        let (ct, ss) = ek.encapsulate(rng).map_err(SyncError::Crypto)?;
        let plain = Message::PqResp { ct: &ct.to_bytes() }.encode()?;
        let sealed = self.seal(&plain)?;
        self.rekey(&ss)?;
        Ok(sealed)
    }

    /// Ініціатор: декапсулює `PqResp` і міняє ключі. Секрет KEM знищується разом зі значенням.
    pub(crate) fn finish_rekey(&mut self, ct: &[u8]) -> Result<(), SyncError> {
        let State::Classical { kem, .. } = &mut self.state else {
            return Err(SyncError::Malformed);
        };
        let secret = kem.take().ok_or(SyncError::Malformed)?;
        let ct = HybridCiphertext::from_bytes(ct).map_err(|_| SyncError::Malformed)?;
        let ss = secret.decapsulate(&ct).map_err(SyncError::Crypto)?;
        self.rekey(&ss)
    }

    fn rekey(&mut self, ss: &SharedSecret) -> Result<(), SyncError> {
        let State::Classical { transport, .. } = core::mem::replace(&mut self.state, State::Broken)
        else {
            return Err(SyncError::Protocol);
        };
        let mut transport = transport;
        let keys = derive_link_keys(transport.handshake_hash(), ss);
        transport.rekey(&keys.initiator, &keys.responder);
        self.state = State::Rekeyed {
            transport,
            binding: keys.binding,
        };
        Ok(())
    }

    /// Шифрує повідомлення. Порядок виклику визначає порядок на лінку: Noise не дозволяє перестановку.
    pub(crate) fn seal(&mut self, plain: &[u8]) -> Result<Vec<u8>, SyncError> {
        let transport = match &mut self.state {
            State::Classical { transport, .. } | State::Rekeyed { transport, .. } => transport,
            _ => return Err(SyncError::Protocol),
        };
        let mut out = vec![0u8; plain.len() + 16];
        let written = transport
            .write_message(plain, &mut out)
            .map_err(SyncError::Crypto)?;
        out.truncate(written);
        Ok(out)
    }

    /// Розшифровує повідомлення. За помилки автентифікації стан не змінюється, тому наступне
    /// справжнє повідомлення читається (Noise §5.1).
    pub(crate) fn open(&mut self, message: &[u8]) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
        let transport = match &mut self.state {
            State::Classical { transport, .. } | State::Rekeyed { transport, .. } => transport,
            _ => return Err(CryptoError::Noise),
        };
        let mut out = Zeroizing::new(vec![0u8; message.len()]);
        let read = transport.read_message(message, &mut out)?;
        out.truncate(read);
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_rng::TestRng;

    fn pair(rng: &mut TestRng) -> (Link, Link) {
        let (a, b) = (LinkKey::generate(rng), LinkKey::generate(rng));
        (
            Link::new(Role::Initiator, &a, 0).unwrap(),
            Link::new(Role::Responder, &b, 0).unwrap(),
        )
    }

    fn handshake(initiator: &mut Link, responder: &mut Link) -> Vec<usize> {
        let mut sizes = Vec::new();
        let mut initiator_turn = true;
        while initiator.is_handshaking() || responder.is_handshaking() {
            let (from, to) = if initiator_turn {
                (&mut *initiator, &mut *responder)
            } else {
                (&mut *responder, &mut *initiator)
            };
            let message = from.write_handshake().unwrap().unwrap();
            sizes.push(message.len());
            to.read_handshake(&message).unwrap();
            from.finish_handshake().unwrap();
            to.finish_handshake().unwrap();
            initiator_turn = !initiator_turn;
        }
        sizes
    }

    fn rekeyed(rng: &mut TestRng) -> (Link, Link) {
        let (mut initiator, mut responder) = pair(rng);
        handshake(&mut initiator, &mut responder);
        let plain = initiator.start_rekey(rng).unwrap();
        let sealed = initiator.seal(&plain).unwrap();
        let opened = responder.open(&sealed).unwrap();
        let Message::PqInit { ek } = Message::decode(&opened).unwrap() else {
            panic!("не PqInit");
        };
        let answer = responder.answer_rekey(ek, rng).unwrap();
        let opened = initiator.open(&answer).unwrap();
        let Message::PqResp { ct } = Message::decode(&opened).unwrap() else {
            panic!("не PqResp");
        };
        initiator.finish_rekey(ct).unwrap();
        (initiator, responder)
    }

    #[test]
    fn handshake_has_the_published_message_lengths() {
        let mut rng = TestRng::new(b"lengths");
        let (mut initiator, mut responder) = pair(&mut rng);
        assert_eq!(handshake(&mut initiator, &mut responder), [32, 96, 64]);
        assert!(initiator.has_transport() && responder.has_transport());
        assert!(!initiator.is_rekeyed());
    }

    #[test]
    fn nothing_is_written_out_of_turn() {
        let mut rng = TestRng::new(b"turn");
        let (mut initiator, mut responder) = pair(&mut rng);
        assert_eq!(responder.write_handshake().unwrap(), None);
        let first = initiator.write_handshake().unwrap().unwrap();
        assert_eq!(initiator.write_handshake().unwrap(), None);
        responder.read_handshake(&first).unwrap();
        assert!(responder.write_handshake().unwrap().is_some());
    }

    #[test]
    fn different_transports_do_not_handshake() {
        let mut rng = TestRng::new(b"prologue");
        let (a, b) = (LinkKey::generate(&mut rng), LinkKey::generate(&mut rng));
        let mut initiator = Link::new(Role::Initiator, &a, 0).unwrap();
        let mut responder = Link::new(Role::Responder, &b, 1).unwrap();
        let first = initiator.write_handshake().unwrap().unwrap();
        responder.read_handshake(&first).unwrap();
        let second = responder.write_handshake().unwrap().unwrap();
        assert!(initiator.read_handshake(&second).is_err());
    }

    #[test]
    fn failed_handshake_cannot_continue() {
        let mut rng = TestRng::new(b"broken");
        let (mut initiator, mut responder) = pair(&mut rng);
        let first = initiator.write_handshake().unwrap().unwrap();
        responder.read_handshake(&first).unwrap();
        let mut second = responder.write_handshake().unwrap().unwrap();
        second[40] ^= 1;
        assert!(matches!(
            initiator.read_handshake(&second),
            Err(SyncError::Crypto(_))
        ));
        assert_eq!(initiator.write_handshake().unwrap(), None);
        assert!(!initiator.has_transport());
        assert!(matches!(initiator.seal(b"x"), Err(SyncError::Protocol)));
    }

    #[test]
    fn rekey_gives_both_sides_the_same_keys_and_binding() {
        let mut rng = TestRng::new(b"rekey");
        let (mut initiator, mut responder) = rekeyed(&mut rng);
        assert!(initiator.is_rekeyed() && responder.is_rekeyed());
        assert_eq!(initiator.binding(), responder.binding());
        assert!(initiator.binding().is_some());
        let sealed = initiator.seal(b"to responder").unwrap();
        assert_eq!(&responder.open(&sealed).unwrap()[..], b"to responder");
        let sealed = responder.seal(b"to initiator").unwrap();
        assert_eq!(&initiator.open(&sealed).unwrap()[..], b"to initiator");
    }

    #[test]
    fn different_links_have_different_binding() {
        let mut rng = TestRng::new(b"binding");
        let (first, _) = rekeyed(&mut rng);
        let (second, _) = rekeyed(&mut rng);
        assert_ne!(first.binding(), second.binding());
    }

    /// Старий ключ не читає нового, новий не читає старого: rekey справді змінив обидва напрямки.
    #[test]
    fn old_and_new_keys_do_not_read_each_other() {
        let mut rng = TestRng::new(b"old new");
        let (mut initiator, mut responder) = pair(&mut rng);
        handshake(&mut initiator, &mut responder);
        let plain = initiator.start_rekey(&mut rng).unwrap();
        let sealed = initiator.seal(&plain).unwrap();
        let opened = responder.open(&sealed).unwrap();
        let Message::PqInit { ek } = Message::decode(&opened).unwrap() else {
            panic!("не PqInit");
        };
        let answer = responder.answer_rekey(ek, &mut rng).unwrap();

        // Відповідач уже на новому ключі, ініціатор ще на старому.
        let new_key = responder.seal(b"new").unwrap();
        assert!(initiator.open(&new_key).is_err());
        let old_key = initiator.seal(b"old").unwrap();
        assert!(responder.open(&old_key).is_err());
        // Лише сам `PqResp` читається старим ключем.
        assert!(initiator.open(&answer).is_ok());
    }

    #[test]
    fn replaced_ciphertext_gives_keys_that_do_not_match() {
        let mut rng = TestRng::new(b"ct");
        let (mut initiator, mut responder) = pair(&mut rng);
        handshake(&mut initiator, &mut responder);
        let plain = initiator.start_rekey(&mut rng).unwrap();
        let sealed = initiator.seal(&plain).unwrap();
        let opened = responder.open(&sealed).unwrap();
        let Message::PqInit { ek } = Message::decode(&opened).unwrap() else {
            panic!("не PqInit");
        };
        let answer = responder.answer_rekey(ek, &mut rng).unwrap();
        let opened = initiator.open(&answer).unwrap();
        let Message::PqResp { ct } = Message::decode(&opened).unwrap() else {
            panic!("не PqResp");
        };
        // Неявна відмова ML-KEM: сторони просто дістають різні ключі, а наступне повідомлення падає.
        let mut changed = ct.to_vec();
        changed[100] ^= 1;
        initiator.finish_rekey(&changed).unwrap();
        let next = initiator.seal(b"next").unwrap();
        assert!(responder.open(&next).is_err());
    }

    #[test]
    fn rekey_messages_are_only_for_their_roles_and_only_once() {
        let mut rng = TestRng::new(b"roles");
        let (mut initiator, mut responder) = pair(&mut rng);
        assert!(initiator.start_rekey(&mut rng).is_err());
        handshake(&mut initiator, &mut responder);
        assert!(responder.start_rekey(&mut rng).is_err());
        assert!(initiator.finish_rekey(&[0; 1120]).is_err());
        let plain = initiator.start_rekey(&mut rng).unwrap();
        assert!(initiator.start_rekey(&mut rng).is_err());
        let Message::PqInit { ek } = Message::decode(&plain).unwrap() else {
            panic!("не PqInit");
        };
        assert!(matches!(
            initiator.answer_rekey(ek, &mut rng),
            Err(SyncError::Malformed)
        ));
        assert!(matches!(
            responder.finish_rekey(&[0; 1120]),
            Err(SyncError::Malformed)
        ));
    }

    /// Секрет ефемерного KEM не лишається після `PqResp`: другий такий самий кадр не приймається.
    #[test]
    fn kem_secret_is_gone_after_the_rekey() {
        let mut rng = TestRng::new(b"gone");
        let (mut initiator, _responder) = rekeyed(&mut rng);
        assert!(matches!(
            initiator.finish_rekey(&[0; 1120]),
            Err(SyncError::Malformed)
        ));
    }

    #[test]
    fn invalid_public_key_is_malformed() {
        let mut rng = TestRng::new(b"bad ek");
        let (mut initiator, mut responder) = pair(&mut rng);
        handshake(&mut initiator, &mut responder);
        // Коефіцієнти ML-KEM поза модулем: усі одиниці.
        assert!(matches!(
            responder.answer_rekey(&[0xff; 1216], &mut rng),
            Err(SyncError::Malformed)
        ));
        assert!(matches!(
            responder.answer_rekey(&[0u8; 10], &mut rng),
            Err(SyncError::Malformed)
        ));
    }

    /// Підроблене повідомлення не ламає лінк: справжнє читається після нього.
    #[test]
    fn forged_message_does_not_break_the_transport() {
        let mut rng = TestRng::new(b"forged");
        let (mut initiator, mut responder) = rekeyed(&mut rng);
        let genuine = initiator.seal(b"genuine").unwrap();
        let mut forged = genuine.clone();
        forged[0] ^= 1;
        assert!(responder.open(&forged).is_err());
        assert_eq!(&responder.open(&genuine).unwrap()[..], b"genuine");
    }

    /// Кожен вхід виведення змінює кожен ключ.
    #[test]
    fn every_input_changes_every_derived_key() {
        let mut rng = TestRng::new(b"derive");
        let secret = HybridKemSecretKey::generate(&mut rng);
        let (_, ss_a) = secret.public_key().encapsulate(&mut rng).unwrap();
        let (_, ss_b) = secret.public_key().encapsulate(&mut rng).unwrap();
        let base = derive_link_keys(&[1; 32], &ss_a);
        let other_hash = derive_link_keys(&[2; 32], &ss_a);
        let other_ss = derive_link_keys(&[1; 32], &ss_b);
        for other in [&other_hash, &other_ss] {
            assert_ne!(*base.initiator, *other.initiator);
            assert_ne!(*base.responder, *other.responder);
            assert_ne!(*base.binding, *other.binding);
        }
        assert_ne!(*base.initiator, *base.responder);
        assert_ne!(*base.initiator, *base.binding);
        assert_ne!(*base.responder, *base.binding);
    }
}
