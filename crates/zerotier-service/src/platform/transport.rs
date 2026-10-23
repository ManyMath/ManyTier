use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use socket2::{Domain, Socket, Type};
use tokio::net::UdpSocket;
use zerotier_node::traits::Transport;

/// Native transport using tokio's UdpSocket.
///
/// This is the production transport for native (non-WASM) platforms.
/// Shadow intercepts real syscalls, so this works transparently in
/// Shadow network simulations.
///
/// An IPv6 socket is bound dual-stack. IPv4 peers then show up as
/// `::ffff:a.b.c.d`; they are handed to the node as plain IPv4 addresses
/// because the node matches paths by `SocketAddr`.
pub struct NativeTransport {
    socket: UdpSocket,
    ipv6: bool,
}

impl NativeTransport {
    /// Bind `[::]:port` for both IPv4 and IPv6, or `0.0.0.0:port` when the
    /// host cannot give us a dual-stack socket.
    pub async fn bind_any(port: u16) -> std::io::Result<Self> {
        match Self::bind(SocketAddr::from((Ipv6Addr::UNSPECIFIED, port))).await {
            Ok(transport) => Ok(transport),
            Err(error) => {
                tracing::warn!(
                    error = %error,
                    "could not bind a dual-stack UDP socket; falling back to IPv4 only"
                );
                Self::bind(SocketAddr::from((Ipv4Addr::UNSPECIFIED, port))).await
            }
        }
    }

    /// Whether IPv6 peers can be reached on this socket.
    pub fn supports_ipv6(&self) -> bool {
        self.ipv6
    }
}

/// `::ffff:a.b.c.d` as the IPv4 address it stands for.
fn unmap_ipv4(addr: SocketAddr) -> SocketAddr {
    match addr {
        SocketAddr::V6(v6) => match v6.ip().to_ipv4_mapped() {
            Some(ip) => SocketAddr::new(IpAddr::V4(ip), v6.port()),
            None => addr,
        },
        SocketAddr::V4(_) => addr,
    }
}

/// IPv4 destinations are written as `::ffff:a.b.c.d` on an IPv6 socket.
fn map_ipv4(addr: SocketAddr) -> SocketAddr {
    match addr {
        SocketAddr::V4(v4) => SocketAddr::new(IpAddr::V6(v4.ip().to_ipv6_mapped()), v4.port()),
        SocketAddr::V6(_) => addr,
    }
}

impl Transport for NativeTransport {
    type Error = std::io::Error;

    async fn bind(addr: SocketAddr) -> Result<Self, Self::Error> {
        let socket = Socket::new(Domain::for_address(addr), Type::DGRAM, None)?;
        if addr.is_ipv6() {
            // The default differs by platform and sysctl.
            socket.set_only_v6(false)?;
        }
        socket.bind(&addr.into())?;
        socket.set_nonblocking(true)?;
        Ok(NativeTransport {
            socket: UdpSocket::from_std(socket.into())?,
            ipv6: addr.is_ipv6(),
        })
    }

    async fn send_to(&self, data: &[u8], addr: SocketAddr) -> Result<usize, Self::Error> {
        let addr = if self.ipv6 {
            map_ipv4(addr)
        } else {
            unmap_ipv4(addr)
        };
        self.socket.send_to(data, addr).await
    }

    async fn recv_from(&self, buf: &mut [u8]) -> Result<(usize, SocketAddr), Self::Error> {
        let (len, from) = self.socket.recv_from(buf).await?;
        Ok((len, unmap_ipv4(from)))
    }

    fn local_addr(&self) -> Result<SocketAddr, Self::Error> {
        self.socket.local_addr()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn mapped_ipv4_is_unmapped_and_nothing_else_is() {
        let mapped: SocketAddr = "[::ffff:192.0.2.7]:9993".parse().unwrap();
        assert_eq!(unmap_ipv4(mapped), "192.0.2.7:9993".parse().unwrap());
        for addr in [
            "192.0.2.7:9993",
            "[2001:db8::7]:9993",
            "[::1]:9993",
            "[::2]:9993",
        ] {
            let addr: SocketAddr = addr.parse().unwrap();
            assert_eq!(unmap_ipv4(addr), addr, "{addr}");
        }
    }

    #[test]
    fn ipv4_destinations_are_mapped_for_an_ipv6_socket() {
        let v4: SocketAddr = "192.0.2.7:9993".parse().unwrap();
        let mapped = map_ipv4(v4);
        assert_eq!(mapped, "[::ffff:192.0.2.7]:9993".parse().unwrap());
        assert_eq!(unmap_ipv4(mapped), v4);
        let v6: SocketAddr = "[2001:db8::7]:9993".parse().unwrap();
        assert_eq!(map_ipv4(v6), v6);
    }

    async fn round_trip(transport: &NativeTransport, peer: &UdpSocket) {
        let port = transport.local_addr().unwrap().port();
        let to_transport = SocketAddr::new(peer.local_addr().unwrap().ip(), port);
        peer.send_to(b"ping", to_transport).await.unwrap();

        let mut buf = [0u8; 16];
        let (len, from) =
            tokio::time::timeout(Duration::from_secs(5), transport.recv_from(&mut buf))
                .await
                .expect("transport did not receive")
                .unwrap();
        assert_eq!(&buf[..len], b"ping");
        assert_eq!(
            from,
            peer.local_addr().unwrap(),
            "source must not be v4-mapped"
        );

        transport.send_to(b"pong", from).await.unwrap();
        let (len, _) = tokio::time::timeout(Duration::from_secs(5), peer.recv_from(&mut buf))
            .await
            .expect("peer did not receive")
            .unwrap();
        assert_eq!(&buf[..len], b"pong");
    }

    #[tokio::test]
    async fn dual_stack_socket_carries_ipv4_and_ipv6() {
        let transport = NativeTransport::bind_any(0).await.unwrap();

        let v4_peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        round_trip(&transport, &v4_peer).await;

        if !transport.supports_ipv6() {
            eprintln!("skipping ::1 round trip: no IPv6 socket");
            return;
        }
        match UdpSocket::bind("[::1]:0").await {
            Ok(v6_peer) => {
                round_trip(&transport, &v6_peer).await;
                eprintln!("verified IPv6 loopback ping/pong alongside IPv4");
            }
            Err(error) => eprintln!("skipping ::1 round trip: {error}"),
        }
    }

    #[tokio::test]
    async fn ipv4_only_socket_accepts_mapped_destinations() {
        let transport = NativeTransport::bind("0.0.0.0:0".parse().unwrap())
            .await
            .unwrap();
        assert!(!transport.supports_ipv6());

        let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        round_trip(&transport, &peer).await;

        let mapped = map_ipv4(peer.local_addr().unwrap());
        transport.send_to(b"mapped", mapped).await.unwrap();
        let mut buf = [0u8; 16];
        let (len, _) = tokio::time::timeout(Duration::from_secs(5), peer.recv_from(&mut buf))
            .await
            .expect("peer did not receive")
            .unwrap();
        assert_eq!(&buf[..len], b"mapped");
    }
}
