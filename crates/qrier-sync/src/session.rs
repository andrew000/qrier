//! Стан-машина зустрічі без вводу-виводу: вхід є байтами і подіями, вихід є байтами, командами до
//! сховища й подіями. Часу, потоків і таймерів тут немає: час приходить через [`Input::Tick`],
//! випадковість через параметр `rng`, кожен виклик завершується негайно (ADR-0036).

use std::collections::VecDeque;

use qrier_crypto::{Epoch, LinkKey};
use rand_core::CryptoRng;

use crate::SyncError;
use crate::command::{Command, Local, Reply, Summary};
use crate::filter::{Filter, FilterClass, RECIPIENT_HASHES, recipient_filter};
use crate::framing::{Deframer, Encoder, Framing};
use crate::link::{Link, Role};
use crate::wire::{AbortReason, Hello, Message};

/// Скільки порушень за сесію дають [`AbortReason::Violations`] і [`Event::PeerBanned`].
pub const MAX_VIOLATIONS: u32 = 8;
/// Скільки сесій просить [`Command::LoadLocal`]: межа класу 4 KiB і ще одна, щоб помітити решту.
pub const LOCAL_LIMIT: u32 = FilterClass::K4.capacity() as u32 + 1;

/// Клас лінка: визначає межі й правила передачі.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LinkClass {
    /// Вузький лінк: BLE.
    Low,
    /// Широкий лінк: LAN.
    High,
}

impl LinkClass {
    const fn handshake_timeout_ms(self) -> u64 {
        match self {
            Self::Low => 5_000,
            Self::High => 10_000,
        }
    }

    const fn idle_timeout_ms(self) -> u64 {
        match self {
            Self::Low => 3_000,
            Self::High => 10_000,
        }
    }

    const fn stream_timeout_ms(self) -> u64 {
        match self {
            Self::Low => 2_000,
            Self::High => 5_000,
        }
    }
}

/// Властивості лінка.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LinkCaps {
    /// Як лінк передає Noise-повідомлення.
    pub framing: Framing,
    /// Клас.
    pub class: LinkClass,
    /// Ідентифікатор транспорту, входить до `prologue`; 0 для симулятора.
    pub transport_id: u16,
}

/// Подія, яку подає викликач.
#[derive(Debug)]
pub enum Input<'a> {
    /// Байти з лінка.
    Link(&'a [u8]),
    /// Лінк зник.
    LinkLost,
    /// Хід часу.
    Tick {
        /// Монотонний час, мс.
        now_ms: u64,
    },
    /// Відповідь на команду.
    Reply(Reply),
}

/// Чому закрилася сесія.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Outcome {
    /// Лінк зник.
    LinkLost,
    /// Сторона надіслала `Abort`.
    PeerAborted(AbortReason),
    /// Порушення формату або порядку, зокрема збій Noise.
    Malformed,
    /// Забагато порушень.
    Violations,
    /// Минув час.
    TimedOut,
    /// Внутрішня помилка цього вузла.
    Internal,
}

/// Зведення співрозмовника з `Hello`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PeerSummary {
    /// `⌊log2(кількість + 1)⌋`.
    pub count_log2: u8,
    /// Найновіша година.
    pub newest_hour: u32,
    /// Найстаріша година.
    pub oldest_hour: u32,
}

/// Подія для викликача.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Event {
    /// Обидві сторони обмінялися `Hello`.
    HelloDone(PeerSummary),
    /// Не всі сесії вмістилися до фільтра цієї зустрічі: решта не отримає своїх bundle.
    FilterTruncated,
    /// Цього співрозмовника варто не приймати 15 хвилин, поки його ID не зміниться.
    PeerBanned,
    /// Сесію закрито; більше нічого не буде.
    Closed(Outcome),
}

/// Байти, надіслані на лінк, за фазами.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PhaseStats {
    /// Рукостискання Noise.
    pub handshake: u64,
    /// `PqInit` або `PqResp`.
    pub rekey: u64,
    /// `Hello`.
    pub hello: u64,
    /// Решта.
    pub other: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Stage {
    Handshake,
    Rekey,
    Hello,
    Established,
    Closed,
}

#[derive(Clone, Copy)]
enum Phase {
    Handshake,
    Rekey,
    Hello,
    Other,
}

/// Одна зустріч. `handle` і `poll_*` не панікують на жодному вході.
pub struct Session {
    role: Role,
    class: LinkClass,
    framing: Framing,
    link: Link,
    encoder: Encoder,
    deframer: Deframer,
    stage: Stage,
    out: VecDeque<Vec<u8>>,
    /// Скільки байтів першого елемента `out` уже віддано; лише на потоці.
    out_offset: usize,
    commands: VecDeque<Command>,
    events: VecDeque<Event>,
    local: Option<Local>,
    hello_sent: bool,
    peer_filter: Option<Filter>,
    peer_summary: Option<PeerSummary>,
    violations: u32,
    clock_ms: u64,
    started_ms: u64,
    last_activity_ms: u64,
    stats: PhaseStats,
}

impl Session {
    /// Починає зустріч. Ініціатор одразу має перше повідомлення для [`Self::poll_transmit`].
    ///
    /// # Помилки
    ///
    /// [`SyncError::Protocol`] за непридатного `mtu`, [`SyncError::Crypto`], якщо не вдалося
    /// створити стан Noise.
    pub fn new(
        role: Role,
        caps: LinkCaps,
        link_key: &LinkKey,
        now_ms: u64,
    ) -> Result<Self, SyncError> {
        let mut session = Self {
            role,
            class: caps.class,
            framing: caps.framing,
            link: Link::new(role, link_key, caps.transport_id)?,
            encoder: Encoder::new(caps.framing),
            deframer: Deframer::new(caps.framing)?,
            stage: Stage::Handshake,
            out: VecDeque::new(),
            out_offset: 0,
            commands: VecDeque::from([Command::LoadLocal { limit: LOCAL_LIMIT }]),
            events: VecDeque::new(),
            local: None,
            hello_sent: false,
            peer_filter: None,
            peer_summary: None,
            violations: 0,
            clock_ms: now_ms,
            started_ms: now_ms,
            last_activity_ms: now_ms,
            stats: PhaseStats::default(),
        };
        if let Some(first) = session.link.write_handshake()? {
            session.enqueue(&first, Phase::Handshake)?;
        }
        Ok(session)
    }

    /// Подає подію. Порушення з боку співрозмовника змінюють стан і не є помилкою виклику.
    ///
    /// # Помилки
    ///
    /// [`SyncError::Protocol`], лише якщо викликач помилився: другий [`Reply::Local`].
    pub fn handle<R: CryptoRng + ?Sized>(
        &mut self,
        input: Input<'_>,
        rng: &mut R,
    ) -> Result<(), SyncError> {
        match input {
            Input::Reply(Reply::Local(local)) => {
                if self.local.is_some() || self.hello_sent {
                    return Err(SyncError::Protocol);
                }
                self.local = Some(local);
                self.try_send_hello(rng);
            }
            Input::LinkLost => {
                self.out.clear();
                self.out_offset = 0;
                self.close(Outcome::LinkLost);
            }
            Input::Tick { now_ms } => self.tick(now_ms),
            Input::Link(bytes) => self.on_link(bytes, rng),
        }
        Ok(())
    }

    fn on_link<R: CryptoRng + ?Sized>(&mut self, bytes: &[u8], rng: &mut R) {
        if self.stage == Stage::Closed {
            return;
        }
        let read = match self.deframer.push(bytes, self.clock_ms) {
            Ok(read) => read,
            Err(_) => {
                self.fail(AbortReason::Malformed, Outcome::Malformed);
                return;
            }
        };
        self.add_violations(read.violations);
        for inbound in read.messages {
            if self.stage == Stage::Closed {
                return;
            }
            self.on_message(&inbound.bytes, inbound.stream, rng);
        }
    }

    fn on_message<R: CryptoRng + ?Sized>(
        &mut self,
        message: &[u8],
        stream: Option<u16>,
        rng: &mut R,
    ) {
        if self.stage == Stage::Handshake {
            self.on_handshake(message, rng);
            return;
        }
        let Ok(plain) = self.link.open(message) else {
            // Noise §5.1: `n` не зріс, тож наступне справжнє повідомлення читається. Номер потоку
            // звільняється, щоб підробка не забрала його в чесного відправника (ADR-0023).
            if let Some(stream) = stream {
                self.deframer.forget(stream);
            }
            self.add_violations(1);
            return;
        };
        self.last_activity_ms = self.clock_ms;
        let Ok(decoded) = Message::decode(&plain) else {
            self.fail(AbortReason::Malformed, Outcome::Malformed);
            return;
        };
        match (self.stage, decoded) {
            (_, Message::Abort { reason }) => self.close(Outcome::PeerAborted(reason)),
            (Stage::Rekey, Message::PqInit { ek }) if self.role == Role::Responder => {
                match self.link.answer_rekey(ek, rng) {
                    Ok(sealed) => {
                        self.push_sealed(&sealed, Phase::Rekey);
                        self.stage = Stage::Hello;
                        self.try_send_hello(rng);
                    }
                    Err(_) => self.fail(AbortReason::Malformed, Outcome::Malformed),
                }
            }
            (Stage::Rekey, Message::PqResp { ct }) if self.role == Role::Initiator => {
                if self.link.finish_rekey(ct).is_ok() {
                    self.stage = Stage::Hello;
                    self.try_send_hello(rng);
                } else {
                    self.fail(AbortReason::Malformed, Outcome::Malformed);
                }
            }
            (Stage::Hello, Message::Hello(hello)) if self.peer_filter.is_none() => {
                self.on_peer_hello(&hello);
            }
            _ => self.fail(AbortReason::Malformed, Outcome::Malformed),
        }
    }

    fn on_handshake<R: CryptoRng + ?Sized>(&mut self, message: &[u8], rng: &mut R) {
        if self.link.read_handshake(message).is_err() {
            self.fail(AbortReason::Malformed, Outcome::Malformed);
            return;
        }
        self.last_activity_ms = self.clock_ms;
        if self.advance_handshake(rng).is_err() {
            self.fail(AbortReason::Internal, Outcome::Internal);
        }
    }

    /// Пише наступне повідомлення рукостискання, а після останнього переходить до rekey.
    fn advance_handshake<R: CryptoRng + ?Sized>(&mut self, rng: &mut R) -> Result<(), SyncError> {
        if let Some(message) = self.link.write_handshake()? {
            self.enqueue(&message, Phase::Handshake)?;
        }
        if self.link.finish_handshake()? {
            self.stage = Stage::Rekey;
            if self.role == Role::Initiator {
                let plain = self.link.start_rekey(rng)?;
                let sealed = self.link.seal(&plain)?;
                self.push_sealed(&sealed, Phase::Rekey);
            }
        }
        Ok(())
    }

    fn on_peer_hello(&mut self, hello: &Hello<'_>) {
        let Ok(filter) = Filter::parse(hello.filter_salt, hello.filter, RECIPIENT_HASHES) else {
            self.fail(AbortReason::Malformed, Outcome::Malformed);
            return;
        };
        self.peer_filter = Some(filter);
        self.peer_summary = Some(PeerSummary {
            count_log2: hello.count_log2,
            newest_hour: hello.newest_hour,
            oldest_hour: hello.oldest_hour,
        });
        self.maybe_established();
    }

    fn maybe_established(&mut self) {
        if let (true, Some(summary)) = (self.hello_sent, self.peer_summary) {
            self.stage = Stage::Established;
            self.events.push_back(Event::HelloDone(summary));
        }
    }

    /// `Hello` іде одразу після rekey, не чекаючи на співрозмовника, якщо локальні дані вже є.
    fn try_send_hello<R: CryptoRng + ?Sized>(&mut self, rng: &mut R) {
        if self.stage != Stage::Hello || self.hello_sent {
            return;
        }
        let Some(mut local) = self.local.take() else {
            return;
        };
        if local.recipient_keys.len() > FilterClass::K4.capacity() {
            local.recipient_keys.truncate(FilterClass::K4.capacity());
            self.events.push_back(Event::FilterTruncated);
        }
        let class = FilterClass::for_contacts(local.recipient_keys.len());
        let built = recipient_filter(
            class,
            &local.recipient_keys,
            &local.first_contact,
            Epoch::from_unix(local.now),
            rng,
        );
        let encoded = built.and_then(|(filter, _)| {
            let (count_log2, newest_hour, oldest_hour) = summary_fields(&local.summary);
            let plain = Message::Hello(Hello {
                count_log2,
                newest_hour,
                oldest_hour,
                filter_salt: filter.salt(),
                filter: filter.bits(),
            })
            .encode()?;
            self.link.seal(&plain)
        });
        match encoded {
            Ok(sealed) => {
                self.push_sealed(&sealed, Phase::Hello);
                self.hello_sent = true;
                self.maybe_established();
            }
            Err(_) => self.fail(AbortReason::Internal, Outcome::Internal),
        }
    }

    fn tick(&mut self, now_ms: u64) {
        if self.stage == Stage::Closed {
            return;
        }
        self.clock_ms = now_ms;
        let expired = self.deframer.expire(now_ms, self.class.stream_timeout_ms());
        self.add_violations(expired);
        let timed_out = match self.stage {
            Stage::Handshake | Stage::Rekey => {
                now_ms.saturating_sub(self.started_ms) >= self.class.handshake_timeout_ms()
            }
            Stage::Hello => {
                now_ms.saturating_sub(self.last_activity_ms) >= self.class.idle_timeout_ms()
            }
            Stage::Established | Stage::Closed => false,
        };
        if timed_out {
            self.fail(AbortReason::Internal, Outcome::TimedOut);
        }
    }

    fn add_violations(&mut self, count: u32) {
        if count == 0 || self.stage == Stage::Closed {
            return;
        }
        self.violations = self.violations.saturating_add(count);
        if self.violations >= MAX_VIOLATIONS {
            self.events.push_back(Event::PeerBanned);
            self.fail(AbortReason::Violations, Outcome::Violations);
        }
    }

    /// Закриває сесію зі збоєм: `Abort`, якщо є чим шифрувати, і подія.
    fn fail(&mut self, reason: AbortReason, outcome: Outcome) {
        if self.stage == Stage::Closed {
            return;
        }
        if self.link.has_transport() {
            let sealed = Message::Abort { reason }
                .encode()
                .and_then(|plain| self.link.seal(&plain));
            if let Ok(sealed) = sealed {
                self.push_sealed(&sealed, Phase::Other);
            }
        }
        self.close(outcome);
    }

    fn close(&mut self, outcome: Outcome) {
        if self.stage != Stage::Closed {
            self.stage = Stage::Closed;
            self.local = None;
            self.events.push_back(Event::Closed(outcome));
        }
    }

    fn push_sealed(&mut self, sealed: &[u8], phase: Phase) {
        if self.enqueue(sealed, phase).is_err() {
            // Шифротекст, який не вміщується в кадри, можливий лише через помилку цього коду.
            self.out.clear();
            self.close(Outcome::Internal);
        }
    }

    fn enqueue(&mut self, message: &[u8], phase: Phase) -> Result<(), SyncError> {
        let units = self.encoder.encode(message)?;
        let bytes: u64 = units.iter().map(|unit| unit.len() as u64).sum();
        match phase {
            Phase::Handshake => self.stats.handshake += bytes,
            Phase::Rekey => self.stats.rekey += bytes,
            Phase::Hello => self.stats.hello += bytes,
            Phase::Other => self.stats.other += bytes,
        }
        self.out.extend(units);
        Ok(())
    }

    /// Наступні байти на лінк, якщо вміщується `room`. На потоці може віддати частину; кадр
    /// віддається лише цілком.
    pub fn poll_transmit(&mut self, room: usize) -> Option<Vec<u8>> {
        let head = self.out.front()?;
        let rest = head.len() - self.out_offset;
        match self.framing {
            Framing::Frames { .. } => {
                if head.len() <= room {
                    self.out.pop_front()
                } else {
                    None
                }
            }
            Framing::Stream => {
                if room == 0 {
                    return None;
                }
                let take = rest.min(room);
                let part = head[self.out_offset..self.out_offset + take].to_vec();
                self.out_offset += take;
                if take == rest {
                    self.out.pop_front();
                    self.out_offset = 0;
                }
                Some(part)
            }
        }
    }

    /// Наступна команда до сховища.
    pub fn poll_command(&mut self) -> Option<Command> {
        self.commands.pop_front()
    }

    /// Наступна подія.
    pub fn poll_event(&mut self) -> Option<Event> {
        self.events.pop_front()
    }

    /// Чи сесія закрита і все надіслане вже віддано.
    #[must_use]
    pub fn is_closed(&self) -> bool {
        self.stage == Stage::Closed && self.out.is_empty()
    }

    /// Фільтр адресата співрозмовника, щойно отримано його `Hello`.
    #[must_use]
    pub const fn peer_filter(&self) -> Option<&Filter> {
        self.peer_filter.as_ref()
    }

    /// Надіслані байти за фазами: для бюджету контакту і симулятора.
    #[must_use]
    pub const fn stats(&self) -> &PhaseStats {
        &self.stats
    }

    /// Кількість порушень цієї сесії.
    #[must_use]
    pub const fn violations(&self) -> u32 {
        self.violations
    }
}

/// `count_log2`, найновіша та найстаріша години. Час поза `u32` годин обмежено: на `count` це не впливає.
fn summary_fields(summary: &Summary) -> (u8, u32, u32) {
    let count_log2 = u8::try_from(summary.count.saturating_add(1).ilog2()).unwrap_or(63);
    if summary.count == 0 {
        return (0, 0, 0);
    }
    let hour = |time: Option<u64>| u32::try_from(time.unwrap_or(0) / 3_600).unwrap_or(u32::MAX);
    let newest = hour(summary.newest_created_at);
    (
        count_log2,
        newest,
        hour(summary.oldest_created_at).min(newest),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn summary(count: u64, oldest: Option<u64>, newest: Option<u64>) -> Summary {
        Summary {
            count,
            oldest_created_at: oldest,
            newest_created_at: newest,
        }
    }

    #[test]
    fn count_is_rounded_down_to_a_power_of_two() {
        for (count, log2) in [(0, 0), (1, 1), (2, 1), (3, 2), (6, 2), (7, 3), (1023, 10)] {
            let fields = summary_fields(&summary(count, Some(7_200), Some(7_200)));
            assert_eq!(fields.0, log2, "{count}");
        }
        assert_eq!(summary_fields(&summary(u64::MAX, Some(0), Some(0))).0, 63);
    }

    #[test]
    fn empty_store_has_a_single_encoding() {
        assert_eq!(
            summary_fields(&summary(0, Some(7_200), Some(10_800))),
            (0, 0, 0)
        );
    }

    #[test]
    fn hours_round_down_and_stay_ordered() {
        assert_eq!(
            summary_fields(&summary(5, Some(7_199), Some(10_800))),
            (2, 3, 1)
        );
        // Лише файли `no_relay`: кількість є, часу звіряння немає.
        assert_eq!(summary_fields(&summary(1, None, None)), (1, 0, 0));
        assert_eq!(
            summary_fields(&summary(1, Some(u64::MAX), Some(u64::MAX))),
            (1, u32::MAX, u32::MAX)
        );
        assert_eq!(
            summary_fields(&summary(1, Some(36_000), Some(3_600))),
            (1, 1, 1)
        );
    }
}
