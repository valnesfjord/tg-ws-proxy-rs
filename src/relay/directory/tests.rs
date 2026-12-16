use super::*;

#[tokio::test]
async fn cancelled_lookup_keeps_progress_past_failed_endpoints() {
    crate::server::install_crypto_provider();
    let first = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let second = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let cert = rcgen::generate_simple_self_signed(vec!["127.0.0.1".into()]).unwrap();
    let directory = Directory {
        anchor: [1; 32],
        current: RwLock::new(Manifest {
            coordinator: [2; 32],
            endpoints: vec![first.local_addr().unwrap(), second.local_addr().unwrap()],
            certificate: hex::encode(cert.serialize_der().unwrap()),
            version: 1,
            expires: now() + 120,
        }),
        embedded: false,
        preferred: AtomicUsize::new(0),
    };
    let out = OutboundConnector::direct();
    let lookup = || directory.post::<bool>(&out, "/v1/lookup", &true);
    tokio::select! {
        result = lookup() => panic!("lookup unexpectedly completed: {result:?}"),
        _ = async {
            drop(first.accept().await.unwrap());
            second.accept().await.unwrap()
        } => {}
        _ = tokio::time::sleep(Duration::from_secs(2)) => panic!("backup not reached"),
    }
    tokio::select! {
        result = lookup() => panic!("lookup unexpectedly completed: {result:?}"),
        _ = first.accept() => panic!("retried failed endpoint"),
        _ = second.accept() => {}
        _ = tokio::time::sleep(Duration::from_secs(2)) => panic!("backup not retried"),
    }
}

fn sign(key: &Identity, m: &Manifest) -> String {
    Bootstrap {
        root: key.public(),
        signed: key.sign("manifest", m).unwrap(),
    }
    .encode()
    .unwrap()
}

#[test]
fn profiles_pin_the_offline_key_and_reject_rollback_and_expiry() {
    crate::server::install_crypto_provider();
    let signer = Identity::ephemeral().unwrap();
    let cert = rcgen::generate_simple_self_signed(vec!["1.1.1.1".into()]).unwrap();
    let mut m = Manifest {
        version: 1,
        coordinator: [1; 32],
        expires: now() + 120,
        endpoints: vec!["1.1.1.1:443".parse().unwrap()],
        certificate: hex::encode(cert.serialize_der().unwrap()),
    };
    let original = sign(&signer, &m);
    let config =
        crate::config::Config::try_from_cli_line(&format!("--relay --relay-bootstrap {original}"))
            .unwrap();
    let directory = Directory::load(&config).unwrap();
    m.version = 2;
    m.coordinator = [2; 32];
    let other = Identity::ephemeral().unwrap();
    assert!(directory.update(&sign(&other, &m), false).is_err());
    let mut altered = Bootstrap::decode(&sign(&signer, &m)).unwrap();
    altered.signed.payload.push(' ');
    assert!(directory.update(&altered.encode().unwrap(), false).is_err());
    assert_eq!(directory.snapshot().unwrap().version, 1);
    directory.update(&sign(&signer, &m), false).unwrap();
    directory.update(&original, false).unwrap();
    assert_eq!(directory.snapshot().unwrap().coordinator, m.coordinator);
    m.version = 3;
    m.expires = now() - 1;
    assert!(directory.update(&sign(&signer, &m), true).is_err());
    let mut config = config;
    config.relay_bootstrap = Some(sign(&signer, &m));
    assert!(Directory::load(&config).is_err());
    m.expires = now() + 120;
    m.endpoints.push("10.0.0.1:443".parse().unwrap());
    assert!(directory.update(&sign(&signer, &m), false).is_err());
}
