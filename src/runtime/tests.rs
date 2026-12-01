use super::*;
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
fn pool_and_foreground_pick_the_last_routable_dc_override() {
    let cfg = dual_stack_dc();
    let runtime = Runtime::new(OutboundConnector::direct());
    for (routed, expected) in [(false, "192.0.2.2"), (true, "2001:db8::1")] {
        runtime
            .ipv6_routes
            .lock()
            .unwrap()
            .insert(IPV6, (Instant::now(), routed));
        assert_eq!(runtime.direct_dc_target(&cfg, 2), Some(expected));
        let targets = runtime.direct_dc_redirects(&cfg);
        assert_eq!(targets.get(&2).map(String::as_str), Some(expected));
        assert_eq!(targets.contains_key(&9), routed);
        assert_eq!(runtime.direct_dc_target(&cfg, 9).is_some(), routed);
        assert_eq!(cfg.dc_target_ip(9), Some("2001:db8::1"));
    }
}

#[test]
fn only_locally_routed_ipv6_targets_need_a_local_route() {
    let cfg = dual_stack_dc();
    for (no_proxy, expected) in [
        ("192.0.2.0/24", "2001:db8::1"),
        ("2001:db8::/32", "192.0.2.2"),
    ] {
        let outbound =
            OutboundConnector::from_config(Some("socks5h://127.0.0.1:1080"), Some(no_proxy), false)
                .unwrap();
        let runtime = Runtime::new(outbound);
        runtime
            .ipv6_routes
            .lock()
            .unwrap()
            .insert(IPV6, (Instant::now(), false));
        assert_eq!(runtime.direct_dc_target(&cfg, 2), Some(expected));
    }
}
