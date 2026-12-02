//! An in-process network of the agents' peer transports (DESIGN.md sections 4.3 and 13.4): in-band sockets
//! and sync listeners keyed by their addresses, datagrams over channels and sync streams over
//! `tokio::io::duplex`. It binds no kernel socket. A test hands one [`PeerWire`] to every agent it starts
//! with `Agent::with_peer_net`, and may bind sockets and listeners on it itself to play a peer.
//!
//! Every datagram passes as it was sent, and none is lost, unless no socket is bound at its destination.
//! WireGuard and the filter are not modelled: whoever binds an address speaks from it.

use std::collections::BTreeMap;
use std::future::Future;
use std::io;
use std::net::SocketAddrV6;
use std::sync::{Arc, Mutex};

use tokio::io::DuplexStream;
use tokio::sync::mpsc;
use wgmeshd::{InBandSocket, PeerNet, SyncListener, SyncTarget};

/// What a datagram channel carries: the bytes and their source.
type Datagram = (Vec<u8>, SocketAddrV6);

/// The network, shared by every agent and the test.
#[derive(Debug, Clone, Default)]
pub(crate) struct PeerWire(Arc<Mutex<Registry>>);

#[derive(Debug, Default)]
struct Registry {
    sockets: BTreeMap<SocketAddrV6, mpsc::Sender<Datagram>>,
    listeners: BTreeMap<SocketAddrV6, mpsc::Sender<(DuplexStream, SocketAddrV6)>>,
    /// The source port of the next stream.
    next_port: u16,
    /// Every stream opened: from, to.
    streams: Vec<(SocketAddrV6, SocketAddrV6)>,
    /// Every bind and listen.
    binds: usize,
}

impl PeerWire {
    fn with<T>(&self, f: impl FnOnce(&mut Registry) -> T) -> T {
        f(&mut self.0.lock().unwrap())
    }

    /// Every stream opened so far, from and to.
    pub(crate) fn streams(&self) -> Vec<(SocketAddrV6, SocketAddrV6)> {
        self.with(|registry| registry.streams.clone())
    }

    /// How many sockets and listeners were bound so far.
    pub(crate) fn binds(&self) -> usize {
        self.with(|registry| registry.binds)
    }

    /// Opens a stream from `from` to the listener at `to`, as a peer would: the client's half, or `None`
    /// when nothing listens there.
    pub(crate) fn connect(&self, from: SocketAddrV6, to: SocketAddrV6) -> Option<DuplexStream> {
        let listener = self.with(|registry| {
            registry.streams.push((from, to));
            registry.listeners.get(&to).cloned()
        })?;
        let (client, server) = tokio::io::duplex(256 * 1024);
        listener.try_send((server, from)).ok()?;
        Some(client)
    }
}

/// An in-band socket of the network.
#[derive(Debug)]
pub(crate) struct WireSocket {
    at: SocketAddrV6,
    inbox: mpsc::Receiver<Datagram>,
    wire: PeerWire,
}

impl Drop for WireSocket {
    fn drop(&mut self) {
        self.wire.with(|registry| registry.sockets.remove(&self.at));
    }
}

impl InBandSocket for WireSocket {
    async fn recv_from(&mut self, buf: &mut [u8]) -> io::Result<(usize, SocketAddrV6)> {
        let Some((bytes, from)) = self.inbox.recv().await else {
            return Err(io::ErrorKind::BrokenPipe.into());
        };
        let len = bytes.len().min(buf.len());
        buf[..len].copy_from_slice(&bytes[..len]);
        Ok((len, from))
    }

    fn send_to(&self, datagram: &[u8], to: SocketAddrV6) -> io::Result<()> {
        let peer = self.wire.with(|registry| registry.sockets.get(&to).cloned());
        if let Some(peer) = peer {
            // A full queue loses the datagram, as the wire may.
            let _ = peer.try_send((datagram.to_vec(), self.at));
        }
        Ok(())
    }
}

/// A sync listener of the network.
#[derive(Debug)]
pub(crate) struct WireListener {
    at: SocketAddrV6,
    inbox: mpsc::Receiver<(DuplexStream, SocketAddrV6)>,
    wire: PeerWire,
}

impl Drop for WireListener {
    fn drop(&mut self) {
        self.wire.with(|registry| registry.listeners.remove(&self.at));
    }
}

impl SyncListener for WireListener {
    type Stream = DuplexStream;

    async fn accept(&mut self) -> io::Result<(DuplexStream, SocketAddrV6)> {
        self.inbox
            .recv()
            .await
            .ok_or_else(|| io::ErrorKind::BrokenPipe.into())
    }
}

impl PeerNet for PeerWire {
    type InBand = WireSocket;
    type Stream = DuplexStream;
    type Listener = WireListener;

    fn bind_in_band(&self, at: SocketAddrV6, _device: Option<&'static str>) -> io::Result<WireSocket> {
        let (sender, inbox) = mpsc::channel(256);
        self.with(|registry| {
            registry.binds += 1;
            if registry.sockets.contains_key(&at) {
                return Err(io::Error::from(io::ErrorKind::AddrInUse));
            }
            registry.sockets.insert(at, sender);
            Ok(())
        })?;
        Ok(WireSocket {
            at,
            inbox,
            wire: self.clone(),
        })
    }

    fn listen_sync(&self, at: SocketAddrV6, _device: Option<&'static str>) -> io::Result<WireListener> {
        let (sender, inbox) = mpsc::channel(16);
        self.with(|registry| {
            registry.binds += 1;
            if registry.listeners.contains_key(&at) {
                return Err(io::Error::from(io::ErrorKind::AddrInUse));
            }
            registry.listeners.insert(at, sender);
            Ok(())
        })?;
        Ok(WireListener {
            at,
            inbox,
            wire: self.clone(),
        })
    }

    fn connect_sync(
        &self,
        target: &SyncTarget,
    ) -> impl Future<Output = io::Result<DuplexStream>> + Send + 'static {
        let port = self.with(|registry| {
            registry.next_port = registry.next_port.wrapping_add(1).max(1);
            40_000_u16.saturating_add(registry.next_port % 20_000)
        });
        let from = SocketAddrV6::new(target.source(), port, 0, 0);
        let stream = self.connect(from, target.destination());
        async move { stream.ok_or_else(|| io::ErrorKind::ConnectionRefused.into()) }
    }
}
