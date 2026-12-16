use super::*;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Fault {
    None,
    Pin,
    Grant,
    Client,
    Mode,
}

async fn exchange(mode: Mode, fault: Fault) {
    crate::server::install_crypto_provider();
    let server = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = server.local_addr().unwrap();
    let mut node = Node {
        id: rand::random(),
        port: addr.port(),
        tls: [0; 32],
        noise: [0; 32],
        hello: rand::random(),
        sni: vec!["site.test".into()],
        exits: vec![Exit::Worker],
    };
    let acceptor = transport::Acceptor::new(&mut node).unwrap();
    let client = Identity::ephemeral().unwrap();
    let authority = Identity::ephemeral().unwrap();
    let mut g = Grant {
        node: node.clone(),
        exit: Exit::Worker,
        ip: "1.1.1.1".parse().unwrap(),
        client: client.public(),
        dc: -4,
        modes: vec![mode],
        expires: now() + 60,
    };
    match fault {
        Fault::Pin if mode == Mode::Tls => g.node.tls[0] ^= 1,
        Fault::Pin => g.node.noise[0] ^= 1,
        Fault::Mode => {
            g.modes = vec![if mode == Mode::Tls {
                Mode::Faketls
            } else {
                Mode::Tls
            }]
        }
        Fault::Client => g.client = Identity::ephemeral().unwrap().public(),
        _ => {}
    }
    let mut ticket = authority.sign("grant", &g).unwrap();
    if fault == Fault::Grant {
        ticket.payload.push(' ');
    }
    let responder = async {
        let (tcp, _) = server.accept().await?;
        let (mut channel, detected) = acceptor.accept(tcp, &node).await?;
        assert_eq!(mode, detected);
        let route =
            transport::authenticate(&mut channel, detected, &node, &authority.public()).await?;
        assert_eq!(route, (-4, Exit::Worker));
        channel.write_u8(1).await?;
        channel.flush().await?;
        let mut buf = vec![0; 16384];
        channel.read_exact(&mut buf).await?;
        assert_eq!(buf, vec![17; 16384]);
        channel.write_all(&buf).await?;
        channel.flush().await?;
        channel.read_u8().await?;
        Ok::<(), io::Error>(())
    };
    let initiator = async {
        let tcp = crate::outbound::OutboundConnector::direct()
            .connect("127.0.0.1", addr.port(), Duration::from_secs(2))
            .await
            .unwrap();
        let mut channel = transport::connect(tcp, &g, &ticket, mode, &client).await?;
        let mut buf = vec![0; 16384];
        channel.write_all(&vec![17; 16384]).await?;
        channel.flush().await?;
        channel.read_exact(&mut buf).await?;
        assert_eq!(buf, vec![17; 16384]);
        channel.write_u8(1).await?;
        channel.flush().await?;
        let _ = channel.read_u8().await;
        Ok::<(), io::Error>(())
    };
    let (a, b) = tokio::join!(responder, initiator);
    assert_eq!(
        a.is_ok(),
        fault == Fault::None,
        "server {mode:?} {fault:?}: {a:?}"
    );
    assert_eq!(
        b.is_ok(),
        fault == Fault::None,
        "client {mode:?} {fault:?}: {b:?}"
    );
}

#[tokio::test]
async fn authenticated_transports_reject_wrong_peers_and_tickets() {
    for mode in [Mode::Tls, Mode::Faketls] {
        for fault in [
            Fault::None,
            Fault::Pin,
            Fault::Client,
            Fault::Grant,
            Fault::Mode,
        ] {
            tokio::time::timeout(Duration::from_secs(4), exchange(mode, fault))
                .await
                .unwrap_or_else(|_| panic!("hung {mode:?} {fault:?}"));
        }
    }
}
