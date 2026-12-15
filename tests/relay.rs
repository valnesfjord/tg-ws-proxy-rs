use tg_ws_proxy_rs::relay::*;

#[test]
fn signatures_are_domain_separated_and_cover_every_byte() {
    let key = Identity::ephemeral().unwrap();
    let mut signed = key.sign("grant", &true).unwrap();
    assert!(signed.verify::<bool>("grant", &key.public()).unwrap());
    assert!(signed.verify::<bool>("heartbeat", &key.public()).is_err());
    assert!(
        signed
            .verify::<bool>("grant", &Identity::ephemeral().unwrap().public())
            .is_err()
    );
    signed.payload.push(' ');
    assert!(signed.verify::<bool>("grant", &key.public()).is_err());
}

#[test]
fn rejects_local_special_and_mapped_endpoints() {
    for ip in [
        "0.0.0.0",
        "10.0.0.1",
        "172.16.0.1",
        "192.168.10.1",
        "169.254.169.254",
        "100.65.0.1",
        "192.0.2.1",
        "224.0.0.1",
        "::",
        "::1",
        "fc00::1",
        "fe80::1",
        "::ffff:127.0.0.1",
        "2001:db8::1",
        "2002:7f00:1::",
        "64:ff9b::1",
    ] {
        assert!(!allowed_ip(ip.parse().unwrap()), "{ip}");
    }
    #[cfg(not(all(feature = "relay-lab", debug_assertions)))]
    for ip in ["127.0.0.1", "172.30.99.2"] {
        assert!(!allowed_ip(ip.parse().unwrap()));
    }
    assert!(allowed_ip("2606:4700:4700::1111".parse().unwrap()));
}

#[test]
fn community_is_a_separate_trust_decision() {
    for zone in tg_ws_proxy_rs::default_domains::fallback_domains() {
        let exit = Exit::Community(zone);
        assert!(exit.permitted(true));
        assert!(!exit.permitted(false));
    }
    assert!(!Exit::Community("other.test".into()).permitted(true));
    assert!(Exit::Worker.permitted(false));
    assert_eq!(Exit::Worker.domain(-2), "kws2-1.web.telegram.org");
    assert_eq!(Exit::Direct.domain(203), "kws2.web.telegram.org");
    for name in [
        "",
        "localhost",
        "site.",
        "foo..test",
        "-a.example",
        "127.0.0.1",
        "foo.test:443",
        "https://site.test",
    ] {
        assert!(!valid_sni(name));
    }
    assert!(DEFAULT_SNI.iter().all(|s| valid_sni(s)));
}

#[test]
fn unsupported_dc_and_arbitrary_destination_are_rejected() {
    let mut g = Grant {
        node: Node {
            id: [0; 32],
            port: 443,
            tls: [0; 32],
            noise: [0; 32],
            hello: [0; 32],
            sni: vec!["site.test".into()],
            exits: vec![Exit::Direct],
        },
        exit: Exit::Direct,
        ip: "1.1.1.1".parse().unwrap(),
        client: [1; 32],
        dc: 2,
        modes: vec![Mode::Tls],
        expires: now() + 120,
    };
    g.validate().unwrap();
    g.dc = i16::MIN;
    assert!(g.validate().is_err());
    g.dc = -4;
    g.exit = Exit::Worker;
    assert!(g.validate().is_err());
    g.exit = Exit::Direct;
    g.expires = now();
    assert!(g.validate().is_err());
    g.expires = now() + 86400;
    assert!(g.validate().is_err());
    let mut json = serde_json::to_value(g).unwrap();
    json["dst"] = "127.0.0.1:22".into();
    assert!(serde_json::from_value::<Grant>(json).is_err());
}
