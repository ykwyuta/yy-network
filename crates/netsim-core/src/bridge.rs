//! TCP and UDP relay between OS sockets and a simulated Internet device.

mod udp;

use udp::UdpRuntime;
pub use udp::{UdpFlow, UdpTarget};

use crate::device::DeviceId;
use crate::nat::NatProto;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, VecDeque};
use std::io::{self, Read, Write};
use std::net::{Ipv4Addr, Shutdown, SocketAddr, SocketAddrV4, TcpListener, TcpStream, UdpSocket};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{channel, Receiver, Sender};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

const MAX_CONNECTIONS: usize = 256;
const SOCKET_BATCH: usize = 32;
const CONNECT_TIMEOUT: Duration = Duration::from_secs(4);

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct BridgeMapping {
    #[serde(default)]
    pub protocol: NatProto,
    /// Listen on all interfaces (0.0.0.0) instead of loopback only.
    pub bind_all: bool,
    pub listen_port: u16,
    pub target_ip: Ipv4Addr,
    pub target_port: u16,
    pub enabled: bool,
}

/// A service reached via an IP interface in the simulated network.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PrivateEndpoint {
    pub enabled: bool,
    pub protocol: NatProto,
    pub port: u16,
    pub target: SocketAddrV4,
}

impl Default for PrivateEndpoint {
    fn default() -> Self {
        Self {
            enabled: false,
            protocol: NatProto::Tcp,
            port: 80,
            target: SocketAddrV4::new(Ipv4Addr::LOCALHOST, 8080),
        }
    }
}

impl PrivateEndpoint {
    pub(crate) fn is_valid(self) -> bool {
        let addr = self.target.ip();
        self.enabled && self.port != 0 && self.target.port() != 0
            && addr.octets()[0] != 0 && !addr.is_multicast() && !addr.is_broadcast()
    }
}

/// A service using an IPv4 address already assigned to the device.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BoundPrivateEndpoint {
    pub ip: Ipv4Addr,
    #[serde(flatten)]
    pub service: PrivateEndpoint,
}

impl BoundPrivateEndpoint {
    pub(crate) fn socket(self) -> SocketAddrV4 {
        SocketAddrV4::new(self.ip, self.service.port)
    }

    pub(crate) fn matches(self, server: SocketAddrV4, protocol: NatProto) -> bool {
        self.service.protocol == protocol && self.socket() == server
    }
}

/// Events from OS sockets into the simulator.
#[derive(Debug)]
pub enum BridgeIn {
    Accepted {
        conn_id: u64,
        device: DeviceId,
        mapping: usize,
        config: BridgeMapping,
        peer: SocketAddr,
        stream: TcpStream,
    },
    Connected {
        conn_id: u64,
        device: DeviceId,
        server: SocketAddrV4,
        result: io::Result<TcpStream>,
    },
    Data {
        conn_id: u64,
        data: Vec<u8>,
    },
    Closed {
        conn_id: u64,
    },
    TcpWritten {
        conn_id: u64,
        bytes: usize,
    },
    TcpError {
        conn_id: u64,
        error: String,
    },
    ListenError {
        device: DeviceId,
        mapping: usize,
        error: String,
    },
    UdpIncoming {
        device: DeviceId,
        mapping: usize,
        config: BridgeMapping,
        listener: u64,
        peer: SocketAddr,
        data: Vec<u8>,
    },
    UdpReturning {
        flow: UdpFlow,
        data: Vec<u8>,
    },
    UdpReadError {
        flow: UdpFlow,
        error: String,
    },
    UdpSent {
        target: UdpTarget,
        result: Result<usize, String>,
    },
}

/// Events from the simulator to real sockets.
#[derive(Clone, Debug, PartialEq)]
pub enum BridgeOut {
    Connect {
        conn_id: u64,
        device: DeviceId,
        client: SocketAddrV4,
        server: SocketAddrV4,
        target: SocketAddrV4,
    },
    Data {
        conn_id: u64,
        data: Vec<u8>,
    },
    Close {
        conn_id: u64,
    },
    ShutdownWrite {
        conn_id: u64,
    },
    Udp {
        target: UdpTarget,
        data: Vec<u8>,
    },
}

enum ListenSocket {
    Tcp(TcpListener),
    Udp(UdpSocket),
}

impl ListenSocket {
    fn bind(addr: SocketAddrV4, protocol: NatProto) -> io::Result<Self> {
        match protocol {
            NatProto::Tcp => {
                let socket = TcpListener::bind(addr)?;
                socket.set_nonblocking(true)?;
                Ok(Self::Tcp(socket))
            }
            NatProto::Udp => {
                let socket = UdpSocket::bind(addr)?;
                socket.set_nonblocking(true)?;
                Ok(Self::Udp(socket))
            }
        }
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        match self {
            Self::Tcp(s) => s.local_addr(),
            Self::Udp(s) => s.local_addr(),
        }
    }
}

struct Listener {
    id: u64,
    config: BridgeMapping,
    socket: ListenSocket,
}

enum WriterMsg {
    Data(Vec<u8>),
    ShutdownWrite,
    Close,
}

/// Runtime transport state. No real sockets are kept in saved topologies.
pub struct BridgeRuntime {
    listeners: HashMap<(DeviceId, usize), Listener>,
    tx: Sender<BridgeIn>,
    rx: Receiver<BridgeIn>,
    events: VecDeque<BridgeIn>,
    listener_cursor: usize,
    prefer_socket: bool,
    writers: HashMap<u64, Sender<WriterMsg>>,
    connecting: HashMap<u64, DeviceId>,
    next_conn: Arc<AtomicU64>,
    udp: UdpRuntime,
    pub(crate) enabled: bool,
    /// Human readable status per listener.
    pub status: HashMap<(DeviceId, usize), String>,
    pub active_connections: usize,
}

impl Default for BridgeRuntime {
    fn default() -> Self {
        let (tx, rx) = channel();
        Self {
            listeners: HashMap::new(),
            tx,
            rx,
            events: VecDeque::new(),
            listener_cursor: 0,
            prefer_socket: true,
            writers: HashMap::new(),
            connecting: HashMap::new(),
            next_conn: Arc::new(AtomicU64::new(1)),
            udp: UdpRuntime::default(),
            enabled: false,
            status: HashMap::new(),
            active_connections: 0,
        }
    }
}

impl BridgeRuntime {
    pub(crate) fn ids(&self) -> Arc<AtomicU64> {
        self.next_conn.clone()
    }

    /// Start/stop real listeners to match the topology.
    pub fn sync(&mut self, wanted: &[(DeviceId, usize, BridgeMapping)]) {
        if cfg!(target_arch = "wasm32") {
            // no OS sockets or threads in the browser: the bridge is a
            // desktop-only feature
            return;
        }
        self.listeners.retain(|key, listener| {
            wanted.iter().any(|(device, index, config)| {
                (*device, *index) == *key && config.enabled && *config == listener.config
            })
        });
        self.status
            .retain(|key, _| self.listeners.contains_key(key));
        for (device, index, config) in wanted {
            let key = (*device, *index);
            if !config.enabled || self.listeners.contains_key(&key) {
                continue;
            }
            let ip = if config.bind_all {
                Ipv4Addr::UNSPECIFIED
            } else {
                Ipv4Addr::LOCALHOST
            };
            let addr = SocketAddrV4::new(ip, config.listen_port);
            let protocol = config.protocol.name().to_uppercase();
            match ListenSocket::bind(addr, config.protocol) {
                Ok(socket) => {
                    let bound = socket.local_addr().unwrap_or(addr.into());
                    self.status
                        .insert(key, format!("{protocol} 待受中 {bound}"));
                    let id = self.next_conn.fetch_add(1, Ordering::Relaxed);
                    self.listeners.insert(
                        key,
                        Listener {
                            id,
                            config: config.clone(),
                            socket,
                        },
                    );
                }
                Err(e) => {
                    self.status
                        .insert(key, format!("{protocol} 待受失敗 {addr}: {e}"));
                }
            }
        }
    }

    pub(crate) fn close_connections(&mut self) {
        for (_, writer) in self.writers.drain() {
            let _ = writer.send(WriterMsg::Close);
        }
        self.connecting.clear();
        self.events.clear();
        self.udp.clear();
        self.active_connections = 0;
    }

    pub fn stop_all(&mut self) {
        self.enabled = false;
        self.sync(&[]);
        self.close_connections();
    }

    pub fn is_listening(&self, dev: DeviceId, idx: usize) -> bool {
        self.listeners.contains_key(&(dev, idx))
    }

    pub fn listener_address(&self, dev: DeviceId, idx: usize) -> Option<SocketAddr> {
        self.listeners.get(&(dev, idx))?.socket.local_addr().ok()
    }

    pub(crate) fn is_current_listener(&self, device: DeviceId, index: usize, id: u64) -> bool {
        self.listeners
            .get(&(device, index))
            .is_some_and(|l| l.id == id)
    }

    /// Poll nonblocking listener and UDP sockets once per simulation slice.
    pub(crate) fn poll_sockets(&mut self, deadline: Option<Instant>) {
        if !self.enabled || self.events.len() >= SOCKET_BATCH {
            return;
        }
        let keys: Vec<_> = self.listeners.keys().copied().collect();
        for _ in 0..keys.len() {
            if self.events.len() >= SOCKET_BATCH / 2
                || deadline.is_some_and(|end| Instant::now() >= end)
            {
                break;
            }
            let (device, mapping) = keys[self.listener_cursor % keys.len()];
            self.listener_cursor = (self.listener_cursor + 1) % keys.len();
            let listener = &self.listeners[&(device, mapping)];
            match &listener.socket {
                ListenSocket::Tcp(socket) if self.writers.len() < MAX_CONNECTIONS => {
                    match socket.accept() {
                        Ok((stream, peer)) => {
                            let conn_id = self.next_conn.fetch_add(1, Ordering::Relaxed);
                            self.events.push_back(BridgeIn::Accepted {
                                conn_id,
                                device,
                                mapping,
                                config: listener.config.clone(),
                                peer,
                                stream,
                            });
                        }
                        Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
                        Err(e) => self.events.push_back(BridgeIn::ListenError {
                            device,
                            mapping,
                            error: e.to_string(),
                        }),
                    }
                }
                ListenSocket::Udp(socket) => {
                    if let Some((peer, data)) = self.udp.receive_incoming(socket) {
                        self.events.push_back(BridgeIn::UdpIncoming {
                            device,
                            mapping,
                            config: listener.config.clone(),
                            listener: listener.id,
                            peer,
                            data,
                        });
                    }
                }
                _ => {}
            }
        }
        self.udp.poll(&mut self.events, SOCKET_BATCH, deadline);
    }

    pub(crate) fn try_event(&mut self) -> Option<BridgeIn> {
        self.prefer_socket = !self.prefer_socket;
        if self.prefer_socket {
            self.events.pop_front().or_else(|| self.rx.try_recv().ok())
        } else {
            self.rx.try_recv().ok().or_else(|| self.events.pop_front())
        }
    }

    pub fn poll(&mut self) -> Vec<BridgeIn> {
        self.poll_sockets(None);
        std::iter::from_fn(|| self.try_event()).collect()
    }

    pub(crate) fn complete_connect(&mut self, id: u64, device: DeviceId) -> bool {
        self.connecting.remove(&id) == Some(device)
    }

    pub(crate) fn close_udp_for(&mut self, device: DeviceId, server: SocketAddrV4) {
        self.udp.close_for(device, server);
        self.events.retain(|event| {
            !matches!(event, BridgeIn::UdpReturning { flow, .. } if flow.device == device && flow.server == server)
        });
    }

    pub fn deliver(&mut self, out: Vec<BridgeOut>) {
        for event in out {
            match event {
                BridgeOut::Connect {
                    conn_id,
                    device,
                    server,
                    target,
                    ..
                } => self.connect(conn_id, device, server, target),
                BridgeOut::Data { conn_id, data } => {
                    if let Some(writer) = self.writers.get(&conn_id) {
                        let _ = writer.send(WriterMsg::Data(data));
                    }
                }
                BridgeOut::ShutdownWrite { conn_id } => {
                    if let Some(writer) = self.writers.get(&conn_id) {
                        let _ = writer.send(WriterMsg::ShutdownWrite);
                    }
                }
                BridgeOut::Close { conn_id } => {
                    self.connecting.remove(&conn_id);
                    if let Some(writer) = self.writers.remove(&conn_id) {
                        let _ = writer.send(WriterMsg::Close);
                    }
                    self.active_connections = self.writers.len();
                }
                BridgeOut::Udp { target, data } if self.enabled => {
                    let result = self
                        .send_udp(target, &data)
                        .map(|()| data.len())
                        .map_err(|e| e.to_string());
                    self.events.push_back(BridgeIn::UdpSent { target, result });
                }
                BridgeOut::Udp { .. } => {}
            }
        }
    }

    fn connect(&mut self, conn_id: u64, device: DeviceId, server: SocketAddrV4, target: SocketAddrV4) {
        if !self.enabled {
            return;
        }
        self.connecting.insert(conn_id, device);
        if self.writers.len() + self.connecting.len() > MAX_CONNECTIONS {
            let result = Err(io::Error::other("外向きTCP接続数の上限に達しました"));
            self.events.push_back(BridgeIn::Connected {
                conn_id,
                device,
                server,
                result,
            });
            return;
        }
        let tx = self.tx.clone();
        let started = thread::Builder::new().spawn(move || {
            let result = TcpStream::connect_timeout(&target.into(), CONNECT_TIMEOUT);
            let _ = tx.send(BridgeIn::Connected {
                conn_id,
                device,
                server,
                result,
            });
        });
        if let Err(e) = started {
            self.events.push_back(BridgeIn::Connected {
                conn_id,
                device,
                server,
                result: Err(e),
            });
        }
    }

    pub(crate) fn attach(&mut self, conn_id: u64, stream: TcpStream) -> io::Result<()> {
        if self.writers.len() >= MAX_CONNECTIONS {
            return Err(io::Error::other("TCP中継接続数の上限に達しました"));
        }
        stream.set_nonblocking(false)?;
        stream.set_nodelay(true)?;
        // Unreachable peers must not leave a real writer blocked indefinitely.
        stream.set_write_timeout(Some(Duration::from_secs(10)))?;
        let reader = stream.try_clone()?;
        let (tx, rx) = channel();
        let events = self.tx.clone();
        thread::spawn(move || writer_loop(stream, rx, conn_id, events));
        let events = self.tx.clone();
        thread::spawn(move || reader_loop(reader, conn_id, events));
        self.writers.insert(conn_id, tx);
        self.active_connections = self.writers.len();
        Ok(())
    }

    fn send_udp(&mut self, target: UdpTarget, data: &[u8]) -> io::Result<()> {
        match target {
            UdpTarget::Outside(flow) => self.udp.send_outside(flow, data),
            UdpTarget::Peer { listener, peer, .. } => {
                let Some(ListenSocket::Udp(socket)) = self
                    .listeners
                    .values()
                    .find(|item| item.id == listener)
                    .map(|item| &item.socket)
                else {
                    return Err(io::Error::new(
                        io::ErrorKind::NotConnected,
                        "UDP待受が停止しました",
                    ));
                };
                socket.send_to(data, peer)?;
                Ok(())
            }
        }
    }
}

impl Drop for BridgeRuntime {
    fn drop(&mut self) {
        self.stop_all();
    }
}

fn reader_loop(mut stream: TcpStream, conn_id: u64, events: Sender<BridgeIn>) {
    let mut buf = [0; 4096];
    loop {
        match stream.read(&mut buf) {
            Ok(0) => {
                let _ = events.send(BridgeIn::Closed { conn_id });
                return;
            }
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            Err(err) => {
                let _ = events.send(BridgeIn::TcpError {
                    conn_id,
                    error: err.to_string(),
                });
                let _ = events.send(BridgeIn::Closed { conn_id });
                return;
            }
            Ok(n) => {
                if events
                    .send(BridgeIn::Data {
                        conn_id,
                        data: buf[..n].to_vec(),
                    })
                    .is_err()
                {
                    return;
                }
            }
        }
    }
}

fn writer_loop(
    mut stream: TcpStream,
    messages: Receiver<WriterMsg>,
    conn_id: u64,
    events: Sender<BridgeIn>,
) {
    while let Ok(message) = messages.recv() {
        match message {
            WriterMsg::Data(data) => {
                if let Err(error) = stream.write_all(&data) {
                    let _ = events.send(BridgeIn::TcpError {
                        conn_id,
                        error: error.to_string(),
                    });
                    break;
                }
                let _ = events.send(BridgeIn::TcpWritten {
                    conn_id,
                    bytes: data.len(),
                });
            }
            WriterMsg::ShutdownWrite => {
                let _ = stream.shutdown(Shutdown::Write);
            }
            WriterMsg::Close => break,
        }
    }
    let _ = stream.flush();
    let _ = stream.shutdown(Shutdown::Both);
}
