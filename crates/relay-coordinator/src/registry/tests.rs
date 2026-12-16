use super::*;

fn entry(id: u8, time: u64) -> Announce {
    Announce {
        node: Node {
            id: [id; 32],
            port: 8443,
            tls: [1; 32],
            noise: [2; 32],
            hello: [3; 32],
            sni: vec!["site.test".into()],
            exits: vec![Exit::Direct],
        },
        network: [0; 32],
        time,
        free: 8,
    }
}
fn request() -> Lookup {
    Lookup {
        client: [4; 32],
        dc: 2,
        modes: vec![Mode::Tls, Mode::Faketls],
        community: false,
    }
}
fn client() -> IpAddr {
    [8, 8, 8, 8].into()
}
fn register(reg: &mut Registry, id: u8) {
    reg.register([1, 1, id, 1].into(), entry(id, 100), 100)
        .unwrap();
    reg.entries.get_mut(&[id; 32]).unwrap().verified = true;
    let route = &mut reg.entries.get_mut(&[id; 32]).unwrap().routes[0];
    route.observe(100, Some(12));
    route.observe(102, Some(10));
}

#[test]
fn probation_quarantine_expiry_and_caps() {
    let mut r = Route::new(2, Mode::Tls, Exit::Direct);
    r.observe(100, Some(10));
    assert_eq!(r.weight(100, 8), 0.);
    r.observe(101, None);
    r.observe(102, Some(20));
    assert_eq!(r.weight(102, 8), 0.);
    r.observe(103, Some(20));
    assert_eq!(r.weight(103, 8), 0.5);
    r.observe(104, Some(30));
    assert!(r.weight(104, 8) > 0.5);
    assert_eq!(r.weight(104, 8), r.weight(104, 65535));
    assert_eq!(r.weight(104, 0), 0.);
    assert_eq!(r.weight(705, 8), 0.);
    r.observe(105, None);
    assert_eq!(r.weight(105, 8), 0.);
    r.observe(106, Some(30));
    assert!(r.weight(106, 8) > 0.);
    for i in 0..24 {
        r.observe(107 + i, Some(500));
    }
    assert_eq!(r.history.len(), 20);
    assert!((r.weight(140, 1) - (21f64 / 22.).powi(2) / 1.5).abs() < 0.0001);
    r.observe(WINDOW + 140, Some(1));
    assert_eq!(r.history.len(), 1);
}

#[test]
fn assignments_do_not_cross_dc_transport_exit_or_lease_boundaries() {
    let mut reg = Registry::new(HashMap::new());
    register(&mut reg, 11);
    let mut req = request();
    let g = reg.lookup(client(), &req, 103).unwrap();
    assert_eq!(g.len(), 1);
    assert_eq!(g[0].modes, [Mode::Tls]);
    req.dc = -2;
    assert!(reg.lookup(client(), &req, 103).unwrap().is_empty());
    req.dc = 2;
    req.modes = vec![Mode::Faketls];
    assert!(reg.lookup(client(), &req, 103).unwrap().is_empty());
    assert!(reg.lookup(client(), &request(), 190).unwrap().is_empty());
    let mut msg = entry(11, 110);
    msg.free = 0;
    reg.register([1, 1, 11, 1].into(), msg, 110).unwrap();
    assert!(reg.lookup(client(), &request(), 110).unwrap().is_empty());
    let mut cf = entry(12, 110);
    cf.node.exits = vec![Exit::Community(
        tg_ws_proxy_rs::default_domains::fallback_domains().remove(0),
    )];
    reg.register([1, 1, 12, 1].into(), cf, 110).unwrap();
    reg.entries.get_mut(&[12; 32]).unwrap().verified = true;
    let r = &mut reg.entries.get_mut(&[12; 32]).unwrap().routes[0];
    r.observe(110, Some(1));
    r.observe(111, Some(1));
    assert!(reg.lookup(client(), &request(), 111).unwrap().is_empty());
    assert_eq!(
        reg.lookup(
            client(),
            &Lookup {
                community: true,
                ..request()
            },
            111
        )
        .unwrap()
        .len(),
        1
    );
}

#[test]
fn heartbeat_replay_hijack_and_mass_registration_are_limited() {
    let mut reg = Registry::new(HashMap::new());
    for id in 1..=8 {
        reg.register([1, 2, 3, id].into(), entry(id, 10), 10)
            .unwrap();
    }
    assert!(reg.register([1, 2, 3, 1].into(), entry(1, 10), 11).is_err());
    assert!(reg.register([1, 2, 3, 1].into(), entry(9, 11), 11).is_err());
    assert!(reg.register([1, 2, 3, 9].into(), entry(9, 11), 11).is_err());
    assert!(reg.register([1, 2, 4, 1].into(), entry(1, 11), 11).is_err());
    assert!(reg.register([1, 2, 4, 1].into(), entry(9, 1), 50).is_err());
    assert_eq!(reg.schedule(11, 2).len(), 2);
    assert_eq!(reg.schedule(12, 20).len(), 6);
    assert!(reg.schedule(100, 20).is_empty());
    let mut limits = Limits::default();
    for _ in 0..36 {
        assert!(limits.admit(client(), 101));
    }
    for _ in 0..240 {
        assert!(!limits.admit(client(), 101));
    }
    assert!(limits.admit([8, 8, 8, 9].into(), 101));
    assert!(limits.admit(client(), 120));
    for n in 1..=240 {
        assert!(limits.admit([2, 2, 2, n].into(), 120));
    }
    assert!(!limits.admit([2, 2, 2, 241].into(), 120));
}

#[test]
fn rotating_keys_in_a_subnet_does_not_dump_the_directory() {
    let mut reg = Registry::new(HashMap::new());
    for id in 1..40 {
        register(&mut reg, id);
    }
    let mut seen = HashSet::new();
    for n in 1..=200 {
        let req = Lookup {
            client: rand::random(),
            ..request()
        };
        let nodes = reg.lookup([8, 8, 8, n].into(), &req, 105).unwrap();
        assert_eq!(nodes.len(), 3);
        seen.extend(nodes.iter().map(|g| g.node.id));
    }
    assert!(seen.len() <= 6);
}

#[test]
fn subnet_pool_covers_direct_routes_without_expanding_on_consent() {
    let mut reg = Registry::new(HashMap::new());
    reg.secret = [1; 32];
    register(&mut reg, 1);
    let zone = tg_ws_proxy_rs::default_domains::fallback_domains().remove(0);
    for id in 2..=7 {
        let mut msg = entry(id, 100);
        msg.node.exits = vec![Exit::Community(zone.clone())];
        reg.register([1, 1, id, 1].into(), msg, 100).unwrap();
        let e = reg.entries.get_mut(&[id; 32]).unwrap();
        e.verified = true;
        e.routes[0].observe(100, Some(1));
        e.routes[0].observe(101, Some(1));
    }
    for subnet in 1..=255 {
        let ip = [8, 8, subnet, 17].into();
        let direct = reg.lookup(ip, &request(), 102).unwrap();
        assert_eq!(direct.len(), 1);
        assert_eq!(direct[0].exit, Exit::Direct);
    }
    let mut seen = HashSet::from([[1; 32]]);
    for n in 1..=100 {
        let req = Lookup {
            community: true,
            client: rand::random(),
            ..request()
        };
        let grants = reg.lookup([8, 8, 8, n].into(), &req, 103).unwrap();
        assert_eq!(grants.len(), 3);
        seen.extend(grants.iter().map(|g| g.node.id));
    }
    assert!(seen.len() <= 6);
}

#[test]
fn restarts_keep_history_but_require_fresh_checks() {
    let mut reg = Registry::new(HashMap::new());
    register(&mut reg, 1);
    let ip = [1, 1, 1, 1].into();
    let mut msg = entry(1, 131);
    msg.node.hello = [99; 32];
    reg.register(ip, msg, 131).unwrap();
    let node = &reg.entries[&[1; 32]];
    assert_eq!(node.routes[0].history.len(), 2);
    assert!(!node.verified && !node.routes[0].admitted);
    assert!(reg.schedule(131 + LEASE, 1).is_empty());
    reg.register(ip, entry(1, 222), 222).unwrap();
    assert_eq!(reg.entries[&[1; 32]].routes[0].history.len(), 2);
    assert!(reg.schedule(222, 1)[0].verify);
    reg.register([1, 1, 1, 2].into(), entry(1, 260), 260)
        .unwrap();
    assert!(reg.entries[&[1; 32]].routes[0].history.is_empty());
    reg.register(ip, entry(1, WINDOW + 300), WINDOW + 300)
        .unwrap();
    assert!(reg.entries[&[1; 32]].routes[0].history.is_empty());
}

#[test]
fn a_probe_only_qualifies_its_original_descriptor_and_exit() {
    let mut reg = Registry::new(HashMap::new());
    let mut a = entry(1, 100);
    a.node.exits.push(Exit::Worker);
    reg.register(client(), a, 100).unwrap();
    let proof = reg.schedule(100, 1).pop().unwrap();
    assert!(proof.verify);
    reg.complete(proof, Some(0), 100);
    let job = reg.schedule(100, 1).pop().unwrap();
    assert_eq!(job.route.exit, Exit::Direct);
    reg.complete(job, None, 101);
    let job = reg.schedule(102, 1).pop().unwrap();
    assert_eq!(job.route.exit, Exit::Worker);
    reg.register(client(), entry(1, 130), 130).unwrap();
    reg.complete(job, Some(12), 131);
    let updated = &reg.entries[&[1; 32]];
    assert!(!updated.verified);
    assert_eq!(updated.routes[0].history, [(101, None)]);
    assert!(updated.routes[1..].iter().all(|r| r.history.is_empty()));
}

#[test]
fn sqlite_restores_samples_without_reviving_old_leases() {
    let mut reg = Registry::new(HashMap::new());
    register(&mut reg, 5);
    let mut db = rusqlite::Connection::open_in_memory().unwrap();
    restore(&db).unwrap();
    persist(&mut db, reg.snapshot()).unwrap();
    let mut restarted = Registry::new(restore(&db).unwrap());
    assert!(restarted.entries.is_empty());
    restarted
        .register([1, 1, 5, 1].into(), entry(5, 105), 105)
        .unwrap();
    assert_eq!(restarted.entries[&[5; 32]].routes[0].history.len(), 2);
    assert!(
        restarted
            .lookup(client(), &request(), 105)
            .unwrap()
            .is_empty()
    );
}

#[test]
fn unproven_port_is_not_probed_once_per_dc() {
    let mut reg = Registry::new(HashMap::new());
    reg.register(client(), entry(1, 100), 100).unwrap();
    let job = reg.schedule(100, 16).pop().unwrap();
    assert!(job.verify);
    reg.complete(job, None, 101);
    assert!(reg.schedule(120, 16).is_empty());
    assert!(reg.schedule(141, 16)[0].verify);
}
