use super::*;
use crate::outbound::IpPreference;
use clap::Parser;

const IPV6: Ipv6Addr = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1);

fn dual_stack_dc() -> Config {
    Config::try_parse_from([
        "tg-ws-proxy",
        "--dc-ip",
        "2:192.0.2.1",
        "--dc-ip",
        "2:192.0.2.2",
        "--dc-ip",
        "2:2001:db8::1",
        "--dc-ip",
        "9:2001:db8::1",
    ])
    .unwrap()
}

#[test]
fn ipv4_preference_keeps_the_last_routable_ipv4_override_first() {
    let cfg = dual_stack_dc();
    let runtime = Runtime::new(OutboundConnector::direct());
    for routed in [false, true] {
        runtime
            .ipv6_routes
            .lock()
            .unwrap()
            .insert(IPV6, (Instant::now(), routed));
        assert_eq!(runtime.direct_dc_target(&cfg, 2), Some("192.0.2.2"));
        let targets = runtime.direct_dc_redirects(&cfg);
        assert_eq!(targets.get(&2).map(String::as_str), Some("192.0.2.2"));
        assert!(!targets.contains_key(&9));
    }
}

#[test]
fn ipv6_preference_selects_ipv6_when_it_has_a_local_route() {
    let cfg = dual_stack_dc();
    let runtime = Runtime::new(
        OutboundConnector::direct().with_ip_settings(IpPreference::Ipv6, true),
    );
    runtime
        .ipv6_routes
        .lock()
        .unwrap()
        .insert(IPV6, (Instant::now(), true));
    assert_eq!(runtime.direct_dc_target(&cfg, 2), Some("2001:db8::1"));
}

#[test]
fn ipv6_preference_falls_back_to_ipv4_when_ipv6_has_no_local_route() {
    let cfg = dual_stack_dc();
    let runtime = Runtime::new(
        OutboundConnector::direct().with_ip_settings(IpPreference::Ipv6, true),
    );
    runtime
        .ipv6_routes
        .lock()
        .unwrap()
        .insert(IPV6, (Instant::now(), false));
    assert_eq!(runtime.direct_dc_target(&cfg, 2), Some("192.0.2.2"));
}

#[test]
fn strict_ipv6_disable_rejects_ipv6_dc_overrides_even_with_a_route() {
    let cfg = dual_stack_dc();
    let runtime = Runtime::new(
        OutboundConnector::direct().with_ip_settings(IpPreference::Ipv6, false),
    );
    runtime
        .ipv6_routes
        .lock()
        .unwrap()
        .insert(IPV6, (Instant::now(), true));
    assert_eq!(runtime.direct_dc_target(&cfg, 2), Some("192.0.2.2"));
    assert_eq!(runtime.direct_dc_target(&cfg, 9), None);
}

#[test]
fn only_direct_ipv6_targets_need_a_local_ipv6_route() {
    for (no_proxy, expected) in [("192.0.2.0/24", true), ("2001:db8::/32", false)] {
        let outbound = OutboundConnector::from_config(
            Some("socks5h://127.0.0.1:1080"),
            Some(no_proxy),
            false,
        )
        .unwrap();
        let runtime = Runtime::new(outbound);
        runtime
            .ipv6_routes
            .lock()
            .unwrap()
            .insert(IPV6, (Instant::now(), false));
        assert_eq!(runtime.can_dial_dc("2001:db8::1"), expected);
    }
}
