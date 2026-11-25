//! Проєкція «вузлів поруч» із подій ядра — та сама, що в десктопа (`qrier-desktop/src/nearby.rs`), але в
//! записах містка. Співрозмовник ключується `ephemeral_id` лише всередині проєкції; назовні його немає.

use std::collections::BTreeMap;

use qrier_core::run::{CoreEvent, SyncRole};

use crate::types::{FailureReason, Meeting, Nearby, Peer};

/// Скільки зустрічей із тими, хто вже зник, пам'ятає проєкція.
pub(crate) const RECENT: usize = 20;

/// Проєкція.
#[derive(Debug, Default)]
pub(crate) struct Projection {
    peers: BTreeMap<(u16, [u8; 16]), Peer>,
    recent: Vec<Meeting>,
    connect_failures: u32,
    last_failure: Option<FailureReason>,
    large_deferred: u32,
}

impl Projection {
    /// Застосовує подію; `true`, якщо проєкція змінилася.
    pub(crate) fn apply(&mut self, event: &CoreEvent, now: u64) -> bool {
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
                let meeting = Meeting {
                    at: now,
                    initiator: *role == SyncRole::Initiator,
                    completed: outcome.is_some(),
                    received: u64::try_from(*received).unwrap_or(u64::MAX),
                    acked: u64::try_from(*acked).unwrap_or(u64::MAX),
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
                self.last_failure = Some((*reason).into());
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
            .or_insert(Peer {
                transport_id,
                since: now,
                last_meeting: None,
                outside,
            })
            .outside = outside;
    }

    fn remember(&mut self, meeting: Meeting) {
        self.recent.push(meeting);
        if self.recent.len() > RECENT {
            self.recent.remove(0);
        }
    }

    /// Знімок для Kotlin.
    pub(crate) fn snapshot(&self) -> Nearby {
        Nearby {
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
            role: SyncRole::Responder,
            outcome: None,
            received,
            acked: 1,
        }
    }

    #[test]
    fn peers_meetings_and_failures_are_projected() {
        let mut nearby = Projection::default();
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
        nearby.apply(&finished(9, 0), 500);
        assert_eq!(nearby.snapshot().recent.len(), 2);

        nearby.apply(
            &CoreEvent::ConnectFailed {
                transport_id: 1,
                ephemeral: [2; 16],
                reason: qrier_core::run::ConnectFailure::Refused,
            },
            600,
        );
        nearby.apply(&CoreEvent::LargeDeferred { count: 4 }, 600);
        let snapshot = nearby.snapshot();
        assert_eq!((snapshot.connect_failures, snapshot.large_deferred), (1, 4));
        assert_eq!(
            snapshot.last_failure,
            Some(crate::types::FailureReason::Refused)
        );
        // Поза підмережею — з позначкою; пізніший PeerSeen її знімає (ADR-0088).
        let outside = CoreEvent::PeerOutside {
            transport_id: 1,
            ephemeral: [7; 16],
        };
        assert!(nearby.apply(&outside, 700));
        assert!(nearby.snapshot().peers.iter().any(|peer| peer.outside));
        assert!(nearby.apply(&seen(7), 800));
        assert!(nearby.snapshot().peers.iter().all(|peer| !peer.outside));
        assert!(!nearby.apply(&CoreEvent::StorageWarning { percent: 95 }, 700));
    }

    #[test]
    fn recent_meetings_are_bounded() {
        let mut nearby = Projection::default();
        for i in 0..30u8 {
            nearby.apply(&finished(i, usize::from(i)), u64::from(i));
        }
        let recent = nearby.snapshot().recent;
        assert_eq!(recent.len(), RECENT);
        assert_eq!(recent[0].received, 10, "найстаріші йдуть першими");
    }
}
