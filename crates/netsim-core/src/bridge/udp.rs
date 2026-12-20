use super::BridgeIn;
use crate::device::DeviceId;
use std::collections::{HashMap, VecDeque};
use std::io;
use std::net::{SocketAddr, SocketAddrV4, UdpSocket};
use std::time::{Duration, Instant};

const IDLE_TIMEOUT: Duration = Duration::from_secs(60);
const MAX_SESSIONS: usize = 256;
const MAX_UDP_PAYLOAD: usize = 65_507;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct UdpFlow {
    pub device: DeviceId,
    pub client: SocketAddrV4,
    pub server: SocketAddrV4,
    /// Actual OS destination. Replies use the virtual server address.
    pub target: SocketAddrV4,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum UdpTarget {
    Outside(UdpFlow),
    Peer {
        device: DeviceId,
        listener: u64,
        peer: SocketAddr,
    },
}

impl UdpTarget {
    pub(crate) fn device(self) -> DeviceId {
        match self {
            Self::Outside(flow) => flow.device,
            Self::Peer { device, .. } => device,
        }
    }
}

struct Session {
    socket: UdpSocket,
    last_used: Instant,
}

pub(super) struct UdpRuntime {
    sessions: HashMap<UdpFlow, Session>,
    buffer: Vec<u8>,
    cursor: usize,
}

impl Default for UdpRuntime {
    fn default() -> Self {
        Self {
            sessions: HashMap::new(),
            buffer: vec![0; MAX_UDP_PAYLOAD],
            cursor: 0,
        }
    }
}

impl UdpRuntime {
    pub fn clear(&mut self) {
        self.sessions.clear();
    }

    pub fn close_for(&mut self, device: DeviceId, server: SocketAddrV4) {
        self.sessions.retain(|flow, _| flow.device != device || flow.server != server);
    }

    pub fn send_outside(&mut self, flow: UdpFlow, data: &[u8]) -> io::Result<()> {
        if !self.sessions.contains_key(&flow) {
            if self.sessions.len() >= MAX_SESSIONS {
                return Err(io::Error::other("外向きUDPセッション数の上限に達しました"));
            }
            let socket = UdpSocket::bind("0.0.0.0:0")?;
            socket.set_nonblocking(true)?;
            socket.connect(flow.target)?;
            self.sessions.insert(
                flow,
                Session {
                    socket,
                    last_used: Instant::now(),
                },
            );
        }
        let session = self.sessions.get_mut(&flow).unwrap();
        session.socket.send(data)?;
        session.last_used = Instant::now();
        Ok(())
    }

    pub fn receive_incoming(&mut self, socket: &UdpSocket) -> Option<(SocketAddr, Vec<u8>)> {
        let (n, peer) = socket.recv_from(&mut self.buffer).ok()?;
        Some((peer, self.buffer[..n].to_vec()))
    }

    pub fn poll(
        &mut self,
        events: &mut VecDeque<BridgeIn>,
        limit: usize,
        deadline: Option<Instant>,
    ) {
        let now = Instant::now();
        self.sessions
            .retain(|_, session| now.duration_since(session.last_used) < IDLE_TIMEOUT);
        let keys: Vec<_> = self.sessions.keys().copied().collect();
        for _ in 0..keys.len() {
            if events.len() >= limit || deadline.is_some_and(|end| Instant::now() >= end) {
                break;
            }
            let flow = keys[self.cursor % keys.len()];
            self.cursor = (self.cursor + 1) % keys.len();
            let session = self.sessions.get_mut(&flow).unwrap();
            match session.socket.recv(&mut self.buffer) {
                Ok(n) => {
                    session.last_used = now;
                    events.push_back(BridgeIn::UdpReturning {
                        flow,
                        data: self.buffer[..n].to_vec(),
                    });
                }
                Err(err)
                    if matches!(
                        err.kind(),
                        io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
                    ) => {}
                Err(err) => {
                    self.sessions.remove(&flow);
                    events.push_back(BridgeIn::UdpReadError {
                        flow,
                        error: err.to_string(),
                    });
                }
            }
        }
    }
}
