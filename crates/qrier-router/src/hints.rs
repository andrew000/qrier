//! `route_hint` контактів вікна ±2 доби: за ним вузол упізнає bundle для свого контакта.

use std::collections::BTreeMap;

use qrier_crypto::tags::RouteHint;
use qrier_crypto::{Epoch, NodeId, TagKey};

/// Відображення `route_hint` на контакт для одного моменту часу. Значення публічні: вони лежать у
/// заголовках bundle й виводяться з карток контактів.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Hints(BTreeMap<[u8; 16], NodeId>);

impl Hints {
    /// Будує таблицю для `now`, секунди Unix. Ключ контакта дає перевірена картка
    /// (`VerifiedPreKeyBundle::first_contact_tag_key`). Перевірка підпису дорога, тому вузол робить її
    /// раз на добу, а не на кожну зустріч; контакта із простроченою карткою таблиця не містить.
    #[must_use]
    pub fn new<'a>(contacts: impl IntoIterator<Item = (NodeId, &'a TagKey)>, now: u64) -> Self {
        let epoch = Epoch::from_unix(now);
        let mut table = BTreeMap::new();
        for (node, key) in contacts {
            for hint in key.route_hint_window(epoch) {
                table.insert(*hint.as_bytes(), node);
            }
        }
        Self(table)
    }

    /// Контакт, для якого призначено bundle із цією підказкою.
    #[must_use]
    pub fn contact_of(&self, hint: &RouteHint) -> Option<NodeId> {
        self.0.get(hint.as_bytes()).copied()
    }
}
