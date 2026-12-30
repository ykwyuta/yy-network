//! Bridge between real OS TCP sockets and the simulated "Internet" device.
//!
//! For every [`BridgeMapping`] a listener thread accepts real TCP connections
//! (e.g. `127.0.0.1:8080`). Each accepted connection becomes a simulated TCP
//! connection that the Internet device opens towards `target_ip:target_port`
//! (typically the public address of a simulated NAT router, which then port
//! forwards into the private network). Bytes are relayed in both directions,
//! so every byte from the outside world travels through the emulated network
//! as real TCP segments and can be observed hop by hop.

use crate::device::DeviceId;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{Ipv4Addr, Shutdown, SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{channel, Receiver, Sender};
use std::sync::Arc;
use std::thread;
use std::time::Duration;

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct BridgeMapping {
    /// Listen on all interfaces (0.0.0.0) instead of loopback only.
    pub bind_all: bool,
    pub listen_port: u16,
    pub target_ip: Ipv4Addr,
    pub target_port: u16,
    pub enabled: bool,
}

/// Events from the real world into the simulator.
#[derive(Debug)]
pub enum BridgeIn {
    Accepted { conn_id: u64, device: DeviceId, mapping: usize, peer: SocketAddr, stream: TcpStream },
    Data { conn_id: u64, data: Vec<u8> },
    Closed { conn_id: u64 },
    ListenError { device: DeviceId, mapping: usize, error: String },
}

/// Events from the simulator to the real world.
#[derive(Clone, Debug, PartialEq)]
pub enum BridgeOut {
    Data { conn_id: u64, data: Vec<u8> },
    Close { conn_id: u64 },
}

struct Listener {
    stop: Arc<AtomicBool>,
    config: BridgeMapping,
}

enum WriterMsg {
    Data(Vec<u8>),
    Close,
}

/// Runtime state of the bridge (threads, sockets). Not serialised.
pub struct BridgeRuntime {
    listeners: HashMap<(DeviceId, usize), Listener>,
    tx: Sender<BridgeIn>,
    rx: Receiver<BridgeIn>,
    writers: HashMap<u64, Sender<WriterMsg>>,
    next_conn: Arc<AtomicU64>,
    /// Human readable status per listener.
    pub status: HashMap<(DeviceId, usize), String>,
    pub active_connections: usize,
}

impl Default for BridgeRuntime {
    fn default() -> Self {
        let (tx, rx) = channel();
        BridgeRuntime {
            listeners: HashMap::new(),
            tx,
            rx,
            writers: HashMap::new(),
            next_conn: Arc::new(AtomicU64::new(1)),
            status: HashMap::new(),
            active_connections: 0,
        }
    }
}

impl BridgeRuntime {
    /// Start/stop listener threads so that they match `wanted`.
    pub fn sync(&mut self, wanted: &[(DeviceId, usize, BridgeMapping)]) {
        if cfg!(target_arch = "wasm32") {
            // no OS sockets or threads in the browser: the bridge is a
            // desktop-only feature
            return;
        }
        // stop listeners that are no longer wanted or changed
        let keys: Vec<_> = self.listeners.keys().copied().collect();
        for k in keys {
            let keep = wanted
                .iter()
                .any(|(d, i, m)| (*d, *i) == k && m.enabled && self.listeners[&k].config == *m);
            if !keep {
                if let Some(l) = self.listeners.remove(&k) {
                    l.stop.store(true, Ordering::SeqCst);
                }
                self.status.remove(&k);
            }
        }
        for (dev, idx, m) in wanted {
            if !m.enabled || self.listeners.contains_key(&(*dev, *idx)) {
                continue;
            }
            let ip = if m.bind_all { Ipv4Addr::UNSPECIFIED } else { Ipv4Addr::LOCALHOST };
            let addr = SocketAddr::from((ip, m.listen_port));
            match TcpListener::bind(addr) {
                Ok(listener) => {
                    let _ = listener.set_nonblocking(true);
                    let stop = Arc::new(AtomicBool::new(false));
                    self.status.insert((*dev, *idx), format!("待受中 {addr}"));
                    let tx = self.tx.clone();
                    let next = self.next_conn.clone();
                    let st = stop.clone();
                    let (dev, idx) = (*dev, *idx);
                    thread::spawn(move || accept_loop(listener, st, tx, next, dev, idx));
                    self.listeners.insert((dev, idx), Listener { stop, config: m.clone() });
                }
                Err(e) => {
                    self.status.insert((*dev, *idx), format!("待受失敗 {addr}: {e}"));
                }
            }
        }
    }

    pub fn stop_all(&mut self) {
        self.sync(&[]);
        for (_, w) in self.writers.drain() {
            let _ = w.send(WriterMsg::Close);
        }
        self.active_connections = 0;
    }

    pub fn is_listening(&self, dev: DeviceId, idx: usize) -> bool {
        self.listeners.contains_key(&(dev, idx))
    }

    /// Collect pending events from the real world.
    pub fn poll(&mut self) -> Vec<BridgeIn> {
        let mut v = Vec::new();
        while let Ok(e) = self.rx.try_recv() {
            v.push(e);
        }
        v
    }

    /// Register the writer of a freshly accepted connection. Called by the
    /// accept thread through `BridgeIn::Accepted` handling.
    fn writer_for(&self, conn_id: u64) -> Option<&Sender<WriterMsg>> {
        self.writers.get(&conn_id)
    }

    /// Deliver simulator output to real sockets.
    pub fn deliver(&mut self, out: Vec<BridgeOut>) {
        for o in out {
            match o {
                BridgeOut::Data { conn_id, data } => {
                    if let Some(w) = self.writer_for(conn_id) {
                        let _ = w.send(WriterMsg::Data(data));
                    }
                }
                BridgeOut::Close { conn_id } => {
                    if let Some(w) = self.writers.remove(&conn_id) {
                        let _ = w.send(WriterMsg::Close);
                    }
                    self.active_connections = self.writers.len();
                }
            }
        }
    }

    /// Attach the writer half of an accepted connection.
    pub fn add_writer(&mut self, conn_id: u64, stream: TcpStream) {
        let (wtx, wrx) = channel::<WriterMsg>();
        thread::spawn(move || writer_loop(stream, wrx));
        self.writers.insert(conn_id, wtx);
        self.active_connections = self.writers.len();
    }
}

impl Drop for BridgeRuntime {
    fn drop(&mut self) {
        self.stop_all();
    }
}

fn accept_loop(
    listener: TcpListener,
    stop: Arc<AtomicBool>,
    tx: Sender<BridgeIn>,
    next: Arc<AtomicU64>,
    dev: DeviceId,
    idx: usize,
) {
    while !stop.load(Ordering::SeqCst) {
        match listener.accept() {
            Ok((stream, peer)) => {
                let conn_id = next.fetch_add(1, Ordering::SeqCst);
                let _ = stream.set_nonblocking(false);
                let _ = stream.set_nodelay(true);
                let Ok(reader) = stream.try_clone() else { continue };
                if tx.send(BridgeIn::Accepted { conn_id, device: dev, mapping: idx, peer, stream }).is_err() {
                    return;
                }
                let tx2 = tx.clone();
                thread::spawn(move || reader_loop(reader, conn_id, tx2));
            }
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                thread::sleep(Duration::from_millis(30));
            }
            Err(e) => {
                let _ = tx.send(BridgeIn::ListenError { device: dev, mapping: idx, error: e.to_string() });
                thread::sleep(Duration::from_millis(200));
            }
        }
    }
}

fn reader_loop(mut s: TcpStream, conn_id: u64, tx: Sender<BridgeIn>) {
    let mut buf = [0u8; 4096];
    loop {
        match s.read(&mut buf) {
            Ok(0) | Err(_) => {
                let _ = tx.send(BridgeIn::Closed { conn_id });
                return;
            }
            Ok(n) => {
                if tx.send(BridgeIn::Data { conn_id, data: buf[..n].to_vec() }).is_err() {
                    return;
                }
            }
        }
    }
}

fn writer_loop(mut s: TcpStream, rx: Receiver<WriterMsg>) {
    while let Ok(m) = rx.recv() {
        match m {
            WriterMsg::Data(d) => {
                if s.write_all(&d).is_err() {
                    break;
                }
            }
            WriterMsg::Close => break,
        }
    }
    let _ = s.flush();
    let _ = s.shutdown(Shutdown::Both);
}

