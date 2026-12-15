//! TPROXY leaves the destination on the accepted socket intact. A TCP relay
//! must send the original transport header, whereas an MTProto tunnel has
//! already consumed it. Save the header even when classification fails.

use std::io;
use std::net::SocketAddr;

use socket2::{Domain, Protocol, Socket, Type};
use tokio::net::{TcpListener, TcpStream};
use tracing::debug;

use super::socks::{TransportHeader, destination_dc, is_telegram, read_transport};
use super::{
    ClientReader, ClientWriter, Inbound, Intercepted, Link, MtprotoTransport, Reject, Session,
};
use crate::config::Config;

pub(super) fn bind(addr: SocketAddr) -> io::Result<TcpListener> {
    let socket = Socket::new(Domain::for_address(addr), Type::STREAM, Some(Protocol::TCP))?;
    if addr.is_ipv4() {
        socket.set_ip_transparent_v4(true)?;
    } else {
        socket.set_only_v6(true)?;
        socket.set_ip_transparent_v6(true)?;
    }
    socket.set_reuse_address(true)?;
    socket.set_nonblocking(true)?;
    socket.bind(&addr.into())?;
    socket.listen(1024)?;
    TcpListener::from_std(socket.into())
}

pub(super) struct Transparent;

impl Inbound for Transparent {
    const NAME: &'static str = "Transparent";

    async fn handshake(
        &self,
        mut stream: TcpStream,
        peer: SocketAddr,
        config: &Config,
        _runtime: &crate::runtime::Runtime,
    ) -> Result<Session, Reject> {
        let destination = stream.local_addr().map_err(|_| Reject::Close)?;
        let ip = destination.ip();
        let dc_idx = destination_dc(ip, config);
        if dc_idx.is_none() && !is_telegram(ip) {
            debug!(%peer, %destination, "transparent listener requires a Telegram original destination");
            return Err(Reject::Close);
        }

        let mut header = TransportHeader::new();
        let transport = read_transport(&mut stream, &mut header, true).await.ok();
        let dc_idx = dc_idx.or_else(|| transport.as_ref().and_then(|transport| transport.named_dc));
        if dc_idx.is_none() && transport.is_some() {
            debug!(%peer, %destination, "unknown transparent DC, add its --socks-dc mapping");
        }
        let transport = transport
            .zip(dc_idx)
            .map(|(transport, dc_idx)| MtprotoTransport {
                dc_idx,
                proto: transport.proto,
                obfuscation: transport.obfuscation,
            });
        let (reader, writer) = stream.into_split();
        Ok(Session::Local(super::LocalSession {
            reader: ClientReader::new(reader, None),
            writer: ClientWriter::new(writer, false),
            transport,
            intercepted: Some(Box::new(Intercepted {
                destination,
                header: header.as_bytes().to_vec(),
                dc_idx,
            })),
        }))
    }

    fn links(&self, _: SocketAddr, _: &Config) -> Vec<Link> {
        Vec::new()
    }
}
