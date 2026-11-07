//! `route_hint` контактів: за ним вузол упізнає bundle для свого контакта. Підказку рахує від епохи
//! `created_at` із заголовка, тому вікна тут немає (ADR-0059).

use qrier_crypto::tags::RouteHint;
use qrier_crypto::{Epoch, NodeId, TagKey};

/// Ключі підказок контактів. Ключ дає перевірена картка (`VerifiedPreKeyBundle::first_contact_tag_key`);
/// перевірка підпису дорога, тому вузол будує значення раз на добу, а не на кожну зустріч.
#[derive(Debug, Default)]
pub struct Hints(Vec<(NodeId, TagKey)>);

impl Clone for Hints {
    fn clone(&self) -> Self {
        Self(
            self.0
                .iter()
                .map(|(node, key)| (*node, TagKey::from_bytes(key.as_bytes())))
                .collect(),
        )
    }
}

impl Hints {
    /// Ключі контактів; контакта із простроченою карткою викликач не передає.
    #[must_use]
    pub fn new<'a>(contacts: impl IntoIterator<Item = (NodeId, &'a TagKey)>) -> Self {
        Self(
            contacts
                .into_iter()
                .map(|(node, key)| (node, TagKey::from_bytes(key.as_bytes())))
                .collect(),
        )
    }

    /// Контакт, для якого призначено bundle із цією підказкою й часом створення: одне обчислення на
    /// контакт.
    #[must_use]
    pub fn contact_of(&self, hint: &RouteHint, created_at: u64) -> Option<NodeId> {
        let epoch = Epoch::from_unix(created_at);
        self.0
            .iter()
            .find(|(_, key)| key.route_hint(epoch).as_bytes() == hint.as_bytes())
            .map(|(node, _)| *node)
    }
}
