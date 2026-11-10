//! Маршрутизація DTN у Qrier: кому віддати bundle, скільки копій, у якому порядку, яким лінком і
//! коли прибирати сховище.
//!
//! Крейт не має вводу-виводу, годинника й випадковості: це чисті функції від значень, час передає
//! викликач. Сховище й лінк належать вузлу, а [`MeetingPolicy`] реалізує [`qrier_sync::Policy`], яку
//! викликає [`qrier_sync::execute`]. Правила описано в `docs/crates/qrier-router.md`.
//!
//! ```
//! use qrier_bundle::Kind;
//! use qrier_router::{Prophet, gc_due, initial_copies, on_encounter, split_copies, Gc};
//!
//! assert_eq!(initial_copies(Kind::Direct), Some(8));
//! assert_eq!(split_copies(8), (4, 4));
//!
//! // Перша зустріч: рівняння 1 RFC 6693 від нуля.
//! let p = on_encounter(None, None, &Prophet::default());
//! assert!((p - 0.495).abs() < 1e-12);
//!
//! // Під час зустрічі сховище не прибирається.
//! assert_eq!(gc_due(0, 7_200, true, &Gc::default()), None);
//! ```

#![forbid(unsafe_code)]
#![deny(missing_docs)]

mod decide;
mod gc;
mod hints;
mod link;
mod order;
mod params;
mod prophet;
mod suspicion;

pub use decide::{MeetingPolicy, Strategy, split_copies};
pub use gc::{Gc, gc_due};
pub use hints::Hints;
pub use link::choose_link;
pub use order::order_of;
pub use params::{initial_copies, ttl_of};
pub use prophet::{Estimates, Prophet, on_encounter, on_transitive, peer_estimate};
pub use suspicion::{Suspicion, is_suspect};
