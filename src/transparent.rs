//! Linux keeps the original destination on a TPROXY socket. The TCP shortcut
//! is learned for that address and port, which can differ even within a DC.

use std::net::IpAddr;

use crate::config::Config;
use crate::inbound::socks::DC_IPS;

mod firewall;
mod health;
pub(crate) mod relay;

pub(crate) use firewall::{Firewall, validate};
pub(crate) use health::{Health, check, monitor};

fn mapped_destinations(config: &Config) -> impl Iterator<Item = (i16, IpAddr)> + '_ {
    DC_IPS.iter().copied().chain(
        config
            .socks_dc
            .iter()
            .map(|mapping| (mapping.dc, mapping.ip)),
    )
}
