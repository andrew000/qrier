//! Проєкція «вузлів поруч» із подій ядра. Інтерфейс читає її знімок
//! після кожної зміни (`docs/plan-ui.md`, ADR-0084).

use std::collections::BTreeMap;

use qrier_core::run::CoreEvent;

use crate::dto;

/// Скільки зустрічей із тими, хто вже зник, пам'ятає проєкція.
const RECENT: usize = 20;

/// Проєкція.
#[derive(Debug, Default)]
pub struct Nearby {
    peers: BTreeMap<(u16, [u8; 16]), dto::Peer>,
    recent: Vec<dto::Meeting>,
    connect_failures: u32,
    last_failure: Option<qrier_core::run::ConnectFailure>,
    large_deferred: u32,
}

impl Nearby {
    /// Застосовує подію; `true`, якщо проєкція змінилася.
    pub fn apply(&mut self, event: &CoreEvent, now: u64) -> bool {
        match event {
            CoreEvent::PeerSeen {
                transport_id,
                ephemeral,
            } => {
                self.see(*transport_id, *ephemeral, now, false);
                true
            }
            CoreEvent::PeerOutside {
                transport_id,
                ephemeral,
            } => {
                self.see(*transport_id, *ephemeral, now, true);
                true
            }
            CoreEvent::PeerGone {
                transport_id,
                ephemeral,
            } => {
                if let Some(peer) = self.peers.remove(&(*transport_id, *ephemeral))
                    && let Some(meeting) = peer.last_meeting
                {
                    self.remember(meeting);
                }
                true
            }
            CoreEvent::MeetingFinished {
                transport_id,
                peer,
                role,
                outcome,
                received,
                acked,
            } => {
                let meeting = dto::Meeting {
                    at: now,
                    initiator: *role == qrier_core::run::SyncRole::Initiator,
                    completed: outcome.is_some(),
                    received: *received,
                    acked: *acked,
                };
                match self.peers.get_mut(&(*transport_id, *peer)) {
                    Some(known) => known.last_meeting = Some(meeting),
                    // Вхідна зустріч від того, кого транспорт не повідомив (пасивний вузол).
                    None => self.remember(meeting),
                }
                true
            }
            CoreEvent::ConnectFailed { reason, .. } => {
                self.connect_failures = self.connect_failures.saturating_add(1);
                self.last_failure = Some(*reason);
                true
            }
            CoreEvent::LargeDeferred { count } => {
                self.large_deferred = *count;
                true
            }
            _ => false,
        }
    }

    /// Співрозмовник видимий: досяжний чи поза підмережею. Час появи — перший, а не останній.
    fn see(&mut self, transport_id: u16, ephemeral: [u8; 16], now: u64, outside: bool) {
        self.peers
            .entry((transport_id, ephemeral))
            .or_insert(dto::Peer {
                transport_id,
                since: now,
                last_meeting: None,
                outside,
            })
            .outside = outside;
    }

    fn remember(&mut self, meeting: dto::Meeting) {
        self.recent.push(meeting);
        if self.recent.len() > RECENT {
            self.recent.remove(0);
        }
    }

    /// Знімок для інтерфейсу.
    #[must_use]
    pub fn snapshot(&self) -> dto::Nearby {
        dto::Nearby {
            peers: self.peers.values().cloned().collect(),
            recent: self.recent.clone(),
            connect_failures: self.connect_failures,
            last_failure: self.last_failure,
            large_deferred: self.large_deferred,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn seen(id: u8) -> CoreEvent {
        CoreEvent::PeerSeen {
            transport_id: 1,
            ephemeral: [id; 16],
        }
    }

    fn finished(id: u8, received: usize) -> CoreEvent {
        CoreEvent::MeetingFinished {
            transport_id: 1,
            peer: [id; 16],
            role: qrier_core::run::SyncRole::Responder,
            outcome: None,
            received,
            acked: 1,
        }
    }

    #[test]
    fn peers_meetings_and_failures_are_projected() {
        let mut nearby = Nearby::default();
        assert!(nearby.apply(&seen(1), 100));
        assert!(nearby.apply(&seen(1), 200), "повтор не змінює часу появи");
        assert!(nearby.apply(&seen(2), 150));
        assert!(nearby.apply(&finished(1, 3), 300));
        let snapshot = nearby.snapshot();
        assert_eq!(snapshot.peers.len(), 2);
        assert_eq!(snapshot.peers[0].since, 100);
        let meeting = snapshot.peers[0].last_meeting.clone().unwrap();
        assert_eq!((meeting.at, meeting.received, meeting.acked), (300, 3, 1));
        assert!(!meeting.initiator && !meeting.completed);
        assert!(snapshot.peers[1].last_meeting.is_none());

        // Зник — зустріч переходить до «нещодавніх».
        assert!(nearby.apply(
            &CoreEvent::PeerGone {
                transport_id: 1,
                ephemeral: [1; 16],
            },
            400
        ));
        let snapshot = nearby.snapshot();
        assert_eq!(snapshot.peers.len(), 1);
        assert_eq!(snapshot.recent.len(), 1);
        // Зустріч із невідомим теж іде до «нещодавніх».
        nearby.apply(&finished(9, 0), 500);
        assert_eq!(nearby.snapshot().recent.len(), 2);

        nearby.apply(
            &CoreEvent::ConnectFailed {
                transport_id: 1,
                ephemeral: [2; 16],
                reason: qrier_core::run::ConnectFailure::TimedOut,
            },
            600,
        );
        nearby.apply(&CoreEvent::LargeDeferred { count: 4 }, 600);
        let snapshot = nearby.snapshot();
        assert_eq!((snapshot.connect_failures, snapshot.large_deferred), (1, 4));
        assert_eq!(
            snapshot.last_failure,
            Some(qrier_core::run::ConnectFailure::TimedOut)
        );
        assert!(!nearby.apply(&CoreEvent::StorageWarning { percent: 95 }, 700));
    }

    /// Сусід поза підмережею видимий з позначкою, а `PeerSeen` після зміни мережі її знімає (ADR-0088).
    #[test]
    fn a_peer_outside_the_subnet_is_marked_and_cleared_by_a_later_sighting() {
        let mut nearby = Nearby::default();
        let outside = CoreEvent::PeerOutside {
            transport_id: 1,
            ephemeral: [5; 16],
        };
        assert!(nearby.apply(&outside, 100));
        let peer = nearby.snapshot().peers[0].clone();
        assert!(peer.outside && peer.since == 100);
        assert!(nearby.apply(&seen(5), 200));
        let peer = nearby.snapshot().peers[0].clone();
        assert!(!peer.outside, "досяжний після зміни мережі");
        assert_eq!(peer.since, 100, "час появи — перший");
        assert!(nearby.apply(&outside, 300));
        assert!(nearby.snapshot().peers[0].outside);
    }

    #[test]
    fn recent_meetings_are_bounded() {
        let mut nearby = Nearby::default();
        for i in 0..30u8 {
            nearby.apply(&finished(i, usize::from(i)), u64::from(i));
        }
        let recent = nearby.snapshot().recent;
        assert_eq!(recent.len(), RECENT);
        assert_eq!(recent[0].received, 10, "найстаріші йдуть першими");
    }
}
