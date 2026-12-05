//! Linux keeps the original destination on a TPROXY socket. The TCP shortcut
//! is learned for that address and port, which can differ even within a DC.

mod firewall;
mod health;
pub(crate) mod relay;

pub(crate) use firewall::{Firewall, validate};
pub(crate) use health::{Health, check, monitor};
