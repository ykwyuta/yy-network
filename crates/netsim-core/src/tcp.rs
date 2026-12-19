//! TCP (RFC 793 / 5681 / 6298 / 6582):
//!
//! * 3-way handshake with the MSS option, graceful close (FIN), reset (RST).
//! * Sliding window: the sender keeps at most min(cwnd, peer window) bytes
//!   in flight; the receiver advertises its free buffer space, buffers
//!   out-of-order segments and answers gaps with duplicate ACKs.
//! * Congestion control: slow start, congestion avoidance, fast retransmit
//!   on three duplicate ACKs and NewReno fast recovery (partial ACKs).
//! * Retransmission timer from measured RTT (SRTT / RTTVAR, Karn's rule,
//!   exponential backoff); on timeout cwnd falls back to one segment.
//! * Delayed ACKs (every second segment or after 40 ms) and a persist timer
//!   that probes a zero window.

use crate::packet::{TcpFlags, TcpSegment};
use crate::{SimTime, MS, SEC};
use std::collections::BTreeMap;
use std::net::IpAddr;

/// Default MSS for Ethernet (1500 - 20 - 20).
pub const MSS: usize = 1460;
/// Default receive buffer.
pub const RCV_BUF: usize = 64 * 1024;
const INIT_RTO: SimTime = SEC;
const MIN_RTO: SimTime = 200 * MS;
const MAX_RTO: SimTime = 60 * SEC;
const MAX_RETRIES: u32 = 8;
const TIME_WAIT: SimTime = 2 * SEC;
const DELAYED_ACK: SimTime = 40 * MS;

/// (local ip, local port, remote ip, remote port)
pub type ConnKey = (IpAddr, u16, IpAddr, u16);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TcpState {
    SynSent,
    SynRcvd,
    Established,
    FinWait1,
    FinWait2,
    CloseWait,
    Closing,
    LastAck,
    TimeWait,
    Closed,
}

impl TcpState {
    pub fn name(&self) -> &'static str {
        match self {
            TcpState::SynSent => "SYN_SENT",
            TcpState::SynRcvd => "SYN_RCVD",
            TcpState::Established => "ESTABLISHED",
            TcpState::FinWait1 => "FIN_WAIT_1",
            TcpState::FinWait2 => "FIN_WAIT_2",
            TcpState::CloseWait => "CLOSE_WAIT",
            TcpState::Closing => "CLOSING",
            TcpState::LastAck => "LAST_ACK",
            TcpState::TimeWait => "TIME_WAIT",
            TcpState::Closed => "CLOSED",
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub enum TcpEvent {
    Opened,
    Data(Vec<u8>),
    PeerClosed,
    Reset,
    Closed,
    StateChange(TcpState, TcpState),
    /// Congestion / flow control news worth logging.
    Info(String),
}

#[derive(Clone, Debug)]
pub struct TcpConn {
    pub key: ConnKey,
    pub state: TcpState,
    pub iss: u32,
    pub snd_una: u32,
    pub rcv_nxt: u32,
    /// Data not yet acknowledged, starting at `snd_una`.
    pub buf: Vec<u8>,
    /// Bytes of `buf` in flight (snd_nxt - snd_una).
    pub sent: usize,
    pub close_requested: bool,
    pub fin_sent: bool,
    pub fin_acked: bool,
    /// Effective MSS (min of ours and the peer's).
    pub mss: usize,
    /// Window the peer advertised.
    pub snd_wnd: usize,
    pub cwnd: usize,
    pub ssthresh: usize,
    pub dupacks: u32,
    /// NewReno: in fast recovery until this sequence number is acked.
    pub recover: Option<u32>,
    pub srtt: Option<SimTime>,
    rttvar: SimTime,
    pub rto: SimTime,
    rtt_probe: Option<(u32, SimTime)>,
    rto_at: Option<SimTime>,
    persist_at: Option<SimTime>,
    persist_backoff: u32,
    retries: u32,
    time_wait_until: SimTime,
    /// Receive side: buffer size and out-of-order segments (seq → data).
    pub rcv_buf: usize,
    pub ooo: BTreeMap<u32, Vec<u8>>,
    ack_pending: u32,
    ack_due: Option<SimTime>,
    pub bytes_in: u64,
    pub bytes_out: u64,
    pub retransmits: u64,
    ss_logged: bool,
}

fn seq_lt(a: u32, b: u32) -> bool {
    (a.wrapping_sub(b) as i32) < 0
}
fn seq_le(a: u32, b: u32) -> bool {
    (a.wrapping_sub(b) as i32) <= 0
}

impl TcpConn {
    fn base(key: ConnKey, iss: u32, state: TcpState, mss: usize) -> Self {
        TcpConn {
            key,
            state,
            iss,
            snd_una: iss,
            rcv_nxt: 0,
            buf: Vec::new(),
            sent: 0,
            close_requested: false,
            fin_sent: false,
            fin_acked: false,
            mss,
            snd_wnd: mss,
            cwnd: mss,
            ssthresh: 65535,
            dupacks: 0,
            recover: None,
            srtt: None,
            rttvar: 0,
            rto: INIT_RTO,
            rtt_probe: None,
            rto_at: None,
            persist_at: None,
            persist_backoff: 0,
            retries: 0,
            time_wait_until: 0,
            rcv_buf: RCV_BUF,
            ooo: BTreeMap::new(),
            ack_pending: 0,
            ack_due: None,
            bytes_in: 0,
            bytes_out: 0,
            retransmits: 0,
            ss_logged: false,
        }
    }

    /// RFC 5681 initial window.
    fn initial_cwnd(mss: usize) -> usize {
        if mss > 2190 {
            2 * mss
        } else if mss > 1095 {
            3 * mss
        } else {
            4 * mss
        }
    }

    /// The application consumes in-order data at once, so the free space is
    /// the whole buffer (out-of-order data sits inside the offered window and
    /// must not shrink it).
    fn rcv_wnd(&self) -> u16 {
        self.rcv_buf.min(65535) as u16
    }

    fn snd_nxt(&self) -> u32 {
        self.snd_una.wrapping_add(self.sent as u32)
    }

    fn seg(&self, seq: u32, flags: u8, payload: Vec<u8>) -> TcpSegment {
        TcpSegment {
            src_port: self.key.1,
            dst_port: self.key.3,
            seq,
            ack: if flags & TcpFlags::ACK != 0 { self.rcv_nxt } else { 0 },
            flags: TcpFlags(flags),
            window: self.rcv_wnd(),
            mss: if flags & TcpFlags::SYN != 0 { Some(self.mss as u16) } else { None },
            payload,
        }
    }

    /// Active open: returns the connection and the SYN to send.
    pub fn connect(key: ConnKey, iss: u32, now: SimTime, mss: usize) -> (Self, TcpSegment) {
        let mut c = Self::base(key, iss, TcpState::SynSent, mss);
        c.rto_at = Some(now + c.rto);
        let syn = c.seg(iss, TcpFlags::SYN, vec![]);
        (c, syn)
    }

    /// Passive open on receipt of a SYN: returns the connection and SYN+ACK.
    pub fn accept(key: ConnKey, iss: u32, syn: &TcpSegment, now: SimTime, mss: usize) -> (Self, TcpSegment) {
        let mut c = Self::base(key, iss, TcpState::SynRcvd, mss);
        c.rcv_nxt = syn.seq.wrapping_add(1);
        c.snd_wnd = syn.window as usize;
        c.rto_at = Some(now + c.rto);
        let sa = c.seg(iss, TcpFlags::SYN | TcpFlags::ACK, vec![]);
        if let Some(m) = syn.mss {
            c.mss = c.mss.min(m as usize);
        }
        c.cwnd = Self::initial_cwnd(c.mss);
        (c, sa)
    }

    pub fn write(&mut self, data: &[u8]) {
        if !self.close_requested {
            self.buf.extend_from_slice(data);
        }
    }

    pub fn close(&mut self) {
        self.close_requested = true;
    }

    pub fn is_closed(&self) -> bool {
        self.state == TcpState::Closed
    }

    pub fn rst(&self) -> TcpSegment {
        self.seg(self.snd_nxt(), TcpFlags::RST | TcpFlags::ACK, vec![])
    }

    fn set_state(&mut self, s: TcpState, ev: &mut Vec<TcpEvent>) {
        if self.state != s {
            ev.push(TcpEvent::StateChange(self.state, s));
            self.state = s;
        }
    }

    fn flight(&self) -> usize {
        self.sent
    }

    fn ack_seg(&mut self) -> TcpSegment {
        self.ack_pending = 0;
        self.ack_due = None;
        let seq = self.snd_nxt().wrapping_add(self.fin_sent as u32);
        self.seg(seq, TcpFlags::ACK, vec![])
    }

    /// Retransmit the first unacknowledged segment.
    fn retransmit_head(&mut self) -> Option<TcpSegment> {
        if self.buf.is_empty() {
            return None;
        }
        let len = self.mss.min(self.buf.len());
        let chunk = self.buf[..len].to_vec();
        self.retransmits += 1;
        self.rtt_probe = None; // Karn
        self.ack_pending = 0;
        self.ack_due = None;
        Some(self.seg(self.snd_una, TcpFlags::ACK, chunk))
    }

    fn rtt_sample(&mut self, r: SimTime) {
        match self.srtt {
            None => {
                self.srtt = Some(r);
                self.rttvar = r / 2;
            }
            Some(s) => {
                let d = s.abs_diff(r);
                self.rttvar = (3 * self.rttvar + d) / 4;
                self.srtt = Some((7 * s + r) / 8);
            }
        }
        let s = self.srtt.unwrap();
        self.rto = (s + (4 * self.rttvar).max(MS)).clamp(MIN_RTO, MAX_RTO);
    }

    /// Process an incoming segment.
    pub fn on_segment(&mut self, s: &TcpSegment, now: SimTime) -> (Vec<TcpSegment>, Vec<TcpEvent>) {
        let mut out = Vec::new();
        let mut ev = Vec::new();
        if s.flags.has(TcpFlags::RST) {
            self.set_state(TcpState::Closed, &mut ev);
            ev.push(TcpEvent::Reset);
            return (out, ev);
        }
        match self.state {
            TcpState::SynSent => {
                if s.flags.has(TcpFlags::SYN) && s.flags.has(TcpFlags::ACK) && s.ack == self.iss.wrapping_add(1) {
                    self.rcv_nxt = s.seq.wrapping_add(1);
                    self.snd_una = self.iss.wrapping_add(1);
                    if let Some(m) = s.mss {
                        self.mss = self.mss.min(m as usize);
                    }
                    self.cwnd = Self::initial_cwnd(self.mss);
                    self.snd_wnd = s.window as usize;
                    if self.retries == 0 {
                        self.rtt_sample(now.saturating_sub(self.rto_at.unwrap_or(now).saturating_sub(self.rto)));
                    }
                    self.set_state(TcpState::Established, &mut ev);
                    self.rto_at = None;
                    self.retries = 0;
                    out.push(self.ack_seg());
                    ev.push(TcpEvent::Opened);
                    ev.push(TcpEvent::Info(format!(
                        "MSS {} / 相手の受信ウィンドウ {} / 初期 cwnd {} (スロースタート開始)",
                        self.mss, self.snd_wnd, self.cwnd
                    )));
                }
                return (out, ev);
            }
            TcpState::SynRcvd => {
                if s.flags.has(TcpFlags::SYN) && !s.flags.has(TcpFlags::ACK) {
                    // retransmitted SYN: resend SYN+ACK
                    out.push(self.seg(self.iss, TcpFlags::SYN | TcpFlags::ACK, vec![]));
                    return (out, ev);
                }
                if s.flags.has(TcpFlags::ACK) && s.ack == self.iss.wrapping_add(1) {
                    self.snd_una = self.iss.wrapping_add(1);
                    self.snd_wnd = s.window as usize;
                    self.set_state(TcpState::Established, &mut ev);
                    self.rto_at = None;
                    self.retries = 0;
                    ev.push(TcpEvent::Opened);
                } else {
                    return (out, ev);
                }
            }
            TcpState::Closed => return (out, ev),
            _ => {}
        }

        // Duplicate SYN+ACK (our ACK was lost): re-ACK.
        if s.flags.has(TcpFlags::SYN) {
            out.push(self.ack_seg());
            return (out, ev);
        }

        // ACK processing
        if s.flags.has(TcpFlags::ACK) {
            let old_wnd = self.snd_wnd;
            let acked = s.ack.wrapping_sub(self.snd_una) as i32;
            let limit = self.sent + self.fin_sent as usize;
            if acked > 0 && acked as usize <= limit {
                let acked = acked as usize;
                let data_acked = acked.min(self.sent);
                self.buf.drain(..data_acked);
                self.sent -= data_acked;
                self.snd_una = self.snd_una.wrapping_add(data_acked as u32);
                if self.fin_sent && acked > data_acked && self.buf.is_empty() {
                    self.fin_acked = true;
                }
                if let Some((end, t)) = self.rtt_probe {
                    if seq_le(end, s.ack) {
                        self.rtt_sample(now.saturating_sub(t));
                        self.rtt_probe = None;
                    }
                }
                self.retries = 0;
                // congestion control
                match self.recover {
                    Some(r) if seq_lt(s.ack, r) => {
                        // partial ACK: the next hole was lost too
                        self.cwnd = self.cwnd.saturating_sub(data_acked) + self.mss;
                        if let Some(x) = self.retransmit_head() {
                            ev.push(TcpEvent::Info(format!("部分ACK (ack={}) → 次の欠落セグメントを再送 (NewReno)", s.ack)));
                            out.push(x);
                        }
                    }
                    Some(_) => {
                        self.recover = None;
                        self.cwnd = self.ssthresh.max(self.mss);
                        ev.push(TcpEvent::Info(format!("高速リカバリ終了 → 輻輳回避 cwnd={} ssthresh={}", self.cwnd, self.ssthresh)));
                    }
                    None => {
                        if self.cwnd < self.ssthresh {
                            self.cwnd += data_acked.min(self.mss);
                            if self.cwnd >= self.ssthresh && !self.ss_logged {
                                self.ss_logged = true;
                                ev.push(TcpEvent::Info(format!(
                                    "cwnd {} が ssthresh {} に到達 → スロースタートから輻輳回避へ",
                                    self.cwnd, self.ssthresh
                                )));
                            }
                        } else if data_acked > 0 {
                            self.cwnd += (self.mss * self.mss / self.cwnd).max(1);
                        }
                    }
                }
                self.dupacks = 0;
                self.rto_at = if self.sent > 0 || (self.fin_sent && !self.fin_acked) { Some(now + self.rto) } else { None };
                if self.fin_acked {
                    match self.state {
                        TcpState::FinWait1 => self.set_state(TcpState::FinWait2, &mut ev),
                        TcpState::Closing => {
                            self.set_state(TcpState::TimeWait, &mut ev);
                            self.time_wait_until = now + TIME_WAIT;
                        }
                        TcpState::LastAck => {
                            self.set_state(TcpState::Closed, &mut ev);
                            ev.push(TcpEvent::Closed);
                            return (out, ev);
                        }
                        _ => {}
                    }
                }
            } else if acked == 0 && s.payload.is_empty() && !s.flags.has(TcpFlags::FIN) && self.sent > 0 && s.window as usize == old_wnd {
                self.dupacks += 1;
                if self.dupacks == 3 && self.recover.is_none() {
                    self.ssthresh = (self.flight() / 2).max(2 * self.mss);
                    self.recover = Some(self.snd_nxt());
                    if let Some(x) = self.retransmit_head() {
                        out.push(x);
                    }
                    self.cwnd = self.ssthresh + 3 * self.mss;
                    self.rto_at = Some(now + self.rto);
                    ev.push(TcpEvent::Info(format!(
                        "重複ACK 3回 (ack={}) → 高速再送 + 高速リカバリ: ssthresh={} cwnd={}",
                        s.ack, self.ssthresh, self.cwnd
                    )));
                } else if self.dupacks > 3 && self.recover.is_some() {
                    self.cwnd += self.mss; // window inflation
                }
            }
            self.snd_wnd = s.window as usize;
            if self.snd_wnd == 0 && old_wnd > 0 {
                ev.push(TcpEvent::Info("相手の受信ウィンドウが 0 → 送信を停止しパーシストタイマで監視".into()));
            } else if self.snd_wnd > 0 && old_wnd == 0 {
                self.persist_at = None;
                self.persist_backoff = 0;
                ev.push(TcpEvent::Info(format!("受信ウィンドウが再び開いた ({} bytes) → 送信再開", self.snd_wnd)));
            }
        }

        // Data
        let mut ack_now = false;
        let receiving = matches!(self.state, TcpState::Established | TcpState::FinWait1 | TcpState::FinWait2);
        if !s.payload.is_empty() && receiving {
            let mut seq = s.seq;
            let mut data: &[u8] = &s.payload;
            // trim what we already have
            if seq_lt(seq, self.rcv_nxt) {
                let skip = self.rcv_nxt.wrapping_sub(seq) as usize;
                if skip >= data.len() {
                    data = &[];
                } else {
                    data = &data[skip..];
                    seq = self.rcv_nxt;
                }
            }
            if data.is_empty() {
                ack_now = true; // duplicate
            } else if seq == self.rcv_nxt {
                let had_gap = !self.ooo.is_empty();
                self.deliver(data.to_vec(), &mut ev);
                // pull in buffered segments that are now in order
                while let Some((&k, _)) = self.ooo.iter().next() {
                    if seq_lt(self.rcv_nxt, k) {
                        break;
                    }
                    let v = self.ooo.remove(&k).unwrap();
                    let skip = self.rcv_nxt.wrapping_sub(k) as usize;
                    if skip < v.len() {
                        self.deliver(v[skip..].to_vec(), &mut ev);
                    }
                }
                if had_gap {
                    ev.push(TcpEvent::Info(format!("欠落が埋まった → バッファの順序外データを渡し ack={}", self.rcv_nxt)));
                    ack_now = true;
                } else {
                    self.ack_pending += 1;
                    if self.ack_pending >= 2 || s.flags.has(TcpFlags::PSH) && self.ack_pending >= 2 {
                        ack_now = true;
                    } else if self.ack_due.is_none() {
                        self.ack_due = Some(now + DELAYED_ACK);
                    }
                }
            } else {
                // out of order: buffer within the window and send a duplicate ACK
                let off = seq.wrapping_sub(self.rcv_nxt) as usize;
                if off + data.len() <= self.rcv_buf {
                    if self.ooo.is_empty() {
                        ev.push(TcpEvent::Info(format!(
                            "順序外のセグメント seq={} (期待 {}) → 受信バッファに保持し重複ACK",
                            seq, self.rcv_nxt
                        )));
                    }
                    self.ooo.entry(seq).or_insert_with(|| data.to_vec());
                }
                ack_now = true;
            }
        }

        // FIN (only in order)
        if s.flags.has(TcpFlags::FIN) {
            ack_now = true;
            let fin_seq = s.seq.wrapping_add(s.payload.len() as u32);
            if fin_seq == self.rcv_nxt {
                self.rcv_nxt = self.rcv_nxt.wrapping_add(1);
                match self.state {
                    TcpState::Established | TcpState::SynRcvd => {
                        self.set_state(TcpState::CloseWait, &mut ev);
                        ev.push(TcpEvent::PeerClosed);
                    }
                    TcpState::FinWait1 => {
                        if self.fin_acked {
                            self.set_state(TcpState::TimeWait, &mut ev);
                            self.time_wait_until = now + TIME_WAIT;
                        } else {
                            self.set_state(TcpState::Closing, &mut ev);
                        }
                        ev.push(TcpEvent::PeerClosed);
                    }
                    TcpState::FinWait2 => {
                        self.set_state(TcpState::TimeWait, &mut ev);
                        self.time_wait_until = now + TIME_WAIT;
                        ev.push(TcpEvent::PeerClosed);
                    }
                    _ => {}
                }
            }
        }
        if ack_now {
            out.push(self.ack_seg());
        }
        (out, ev)
    }

    fn deliver(&mut self, data: Vec<u8>, ev: &mut Vec<TcpEvent>) {
        self.rcv_nxt = self.rcv_nxt.wrapping_add(data.len() as u32);
        self.bytes_in += data.len() as u64;
        ev.push(TcpEvent::Data(data));
    }

    /// Transmit pending data / FIN and run the timers.
    pub fn poll(&mut self, now: SimTime) -> (Vec<TcpSegment>, Vec<TcpEvent>) {
        let mut out = Vec::new();
        let mut ev = Vec::new();
        match self.state {
            TcpState::TimeWait => {
                if now >= self.time_wait_until {
                    self.set_state(TcpState::Closed, &mut ev);
                    ev.push(TcpEvent::Closed);
                }
                return (out, ev);
            }
            TcpState::Closed => return (out, ev),
            _ => {}
        }

        // Retransmission timeout
        if let Some(t) = self.rto_at {
            if now >= t {
                self.retries += 1;
                if self.retries > MAX_RETRIES {
                    self.set_state(TcpState::Closed, &mut ev);
                    ev.push(TcpEvent::Reset);
                    return (out, ev);
                }
                self.rto = (self.rto * 2).min(MAX_RTO);
                self.rto_at = Some(now + self.rto);
                self.rtt_probe = None;
                match self.state {
                    TcpState::SynSent => {
                        out.push(self.seg(self.iss, TcpFlags::SYN, vec![]));
                        return (out, ev);
                    }
                    TcpState::SynRcvd => {
                        out.push(self.seg(self.iss, TcpFlags::SYN | TcpFlags::ACK, vec![]));
                        return (out, ev);
                    }
                    _ => {
                        if self.sent > 0 {
                            self.ssthresh = (self.flight() / 2).max(2 * self.mss);
                            self.cwnd = self.mss;
                            self.recover = None;
                            self.dupacks = 0;
                            self.ss_logged = false;
                            ev.push(TcpEvent::Info(format!(
                                "再送タイムアウト (RTO {}ms) → ssthresh={} cwnd=1セグメント でスロースタートからやり直し",
                                self.rto / 2 / MS,
                                self.ssthresh
                            )));
                            self.retransmits += 1;
                        }
                        self.sent = 0;
                        if self.fin_sent && !self.fin_acked {
                            self.fin_sent = false;
                        }
                    }
                }
            }
        }

        if matches!(self.state, TcpState::SynSent | TcpState::SynRcvd) {
            return (out, ev);
        }

        // Data within min(cwnd, peer window)
        let wnd = self.cwnd.min(self.snd_wnd);
        while self.sent < self.buf.len() && self.sent < wnd {
            let len = self.mss.min(self.buf.len() - self.sent).min(wnd - self.sent);
            // silly window avoidance: no small segments while more data waits
            if len < self.mss && len < self.buf.len() - self.sent {
                break;
            }
            let chunk = self.buf[self.sent..self.sent + len].to_vec();
            let seq = self.snd_nxt();
            let end = self.sent + len;
            let flags = TcpFlags::ACK | if end == self.buf.len() { TcpFlags::PSH } else { 0 };
            self.bytes_out += chunk.len() as u64;
            out.push(self.seg(seq, flags, chunk));
            self.ack_pending = 0;
            self.ack_due = None;
            self.sent = end;
            if self.rtt_probe.is_none() {
                self.rtt_probe = Some((self.snd_nxt(), now));
            }
            if self.rto_at.is_none() {
                self.rto_at = Some(now + self.rto);
            }
        }

        // Zero window: persist timer probes with one byte
        if self.snd_wnd == 0 && self.sent == 0 && !self.buf.is_empty() {
            match self.persist_at {
                None => self.persist_at = Some(now + self.rto),
                Some(t) if now >= t => {
                    self.persist_backoff = (self.persist_backoff + 1).min(6);
                    self.persist_at = Some(now + (self.rto << self.persist_backoff).min(MAX_RTO));
                    ev.push(TcpEvent::Info("ウィンドウプローブ (1バイト) を送信".into()));
                    out.push(self.seg(self.snd_una, TcpFlags::ACK, self.buf[..1].to_vec()));
                }
                _ => {}
            }
        }

        // FIN
        if self.close_requested && self.sent == self.buf.len() && !self.fin_sent && !self.fin_acked {
            let seq = self.snd_nxt();
            out.push(self.seg(seq, TcpFlags::FIN | TcpFlags::ACK, vec![]));
            self.ack_pending = 0;
            self.ack_due = None;
            self.fin_sent = true;
            if self.rto_at.is_none() {
                self.rto_at = Some(now + self.rto);
            }
            match self.state {
                TcpState::Established => self.set_state(TcpState::FinWait1, &mut ev),
                TcpState::CloseWait => self.set_state(TcpState::LastAck, &mut ev),
                _ => {}
            }
        }

        // Delayed ACK
        if let Some(t) = self.ack_due {
            if now >= t {
                out.push(self.ack_seg());
            }
        }
        (out, ev)
    }

    /// One-line summary of the window / congestion state.
    /// Path MTU shrank: use smaller segments and resend the unacked data.
    pub fn reduce_mss(&mut self, mss: usize) -> bool {
        if mss >= self.mss {
            return false;
        }
        self.mss = mss;
        self.cwnd = self.cwnd.max(mss);
        self.sent = 0;
        self.rtt_probe = None;
        self.retransmits += 1;
        if self.fin_sent && !self.fin_acked {
            self.fin_sent = false;
        }
        true
    }

    pub fn window_info(&self) -> String {
        let srtt = self.srtt.map(|s| format!("{:.1}ms", s as f64 / MS as f64)).unwrap_or("-".into());
        let phase = if self.recover.is_some() {
            "高速リカバリ"
        } else if self.cwnd < self.ssthresh {
            "スロースタート"
        } else {
            "輻輳回避"
        };
        format!(
            "cwnd {} / ssthresh {} / 相手rwnd {} / 送信中 {} / SRTT {srtt} RTO {}ms / {phase} / 再送 {}",
            self.cwnd,
            self.ssthresh,
            self.snd_wnd,
            self.sent,
            self.rto / MS,
            self.retransmits
        )
    }
}

/// Build an RST in response to a segment that matches no connection.
pub fn reset_for(s: &TcpSegment) -> Option<TcpSegment> {
    if s.flags.has(TcpFlags::RST) {
        return None;
    }
    let (seq, ack, flags) = if s.flags.has(TcpFlags::ACK) {
        (s.ack, 0, TcpFlags::RST)
    } else {
        let len = s.payload.len() as u32 + s.flags.has(TcpFlags::SYN) as u32 + s.flags.has(TcpFlags::FIN) as u32;
        (0, s.seq.wrapping_add(len), TcpFlags::RST | TcpFlags::ACK)
    };
    Some(TcpSegment { src_port: s.dst_port, dst_port: s.src_port, seq, ack, flags: TcpFlags(flags), window: 0, mss: None, payload: vec![] })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    fn key(a: u8, pa: u16, b: u8, pb: u16) -> ConnKey {
        (Ipv4Addr::new(10, 0, 0, a).into(), pa, Ipv4Addr::new(10, 0, 0, b).into(), pb)
    }

    fn pair() -> (TcpConn, TcpConn) {
        let (mut c, syn) = TcpConn::connect(key(1, 5000, 2, 80), 100, 0, MSS);
        let (mut s, synack) = TcpConn::accept(key(2, 80, 1, 5000), 900, &syn, 0, 1000);
        let (acks, ev) = c.on_segment(&synack, 10 * MS);
        assert!(ev.contains(&TcpEvent::Opened));
        let (_, ev) = s.on_segment(&acks[0], 10 * MS);
        assert!(ev.contains(&TcpEvent::Opened));
        (c, s)
    }

    #[test]
    fn handshake_data_close() {
        let (mut c, mut s) = pair();
        assert_eq!(c.mss, 1000);
        c.write(b"hello");
        let (segs, _) = c.poll(3);
        assert_eq!(segs.len(), 1);
        let (acks, ev) = s.on_segment(&segs[0], 4);
        assert_eq!(ev, vec![TcpEvent::Data(b"hello".to_vec())]);
        assert!(acks.is_empty()); // delayed
        let (acks, _) = s.poll(4 + DELAYED_ACK);
        c.on_segment(&acks[0], 5 + DELAYED_ACK);
        assert!(c.buf.is_empty());
        // client closes
        c.close();
        let (fin, _) = c.poll(6 * SEC);
        let (r, ev) = s.on_segment(&fin[0], 7 * SEC);
        assert!(ev.contains(&TcpEvent::PeerClosed));
        c.on_segment(&r[0], 8 * SEC);
        assert_eq!(c.state, TcpState::FinWait2);
        s.close();
        let (fin2, _) = s.poll(9 * SEC);
        let (r2, _) = c.on_segment(&fin2[0], 10 * SEC);
        assert_eq!(c.state, TcpState::TimeWait);
        let (_, ev) = s.on_segment(&r2[0], 11 * SEC);
        assert!(ev.contains(&TcpEvent::Closed));
        assert_eq!(s.state, TcpState::Closed);
    }

    #[test]
    fn slow_start_grows_cwnd() {
        let (mut c, mut s) = pair();
        c.write(&vec![7u8; 50_000]);
        let iw = c.cwnd;
        assert_eq!(iw, 4000);
        let mut now = 20 * MS;
        let (mut segs, _) = c.poll(now);
        assert_eq!(segs.len(), 4); // limited by the initial window
        for _ in 0..3 {
            now += 10 * MS;
            let mut acks = Vec::new();
            for sg in &segs {
                acks.extend(s.on_segment(sg, now).0);
            }
            acks.extend(s.poll(now + DELAYED_ACK).0);
            now += DELAYED_ACK + 10 * MS;
            segs.clear();
            for a in &acks {
                segs.extend(c.on_segment(a, now).0);
            }
            segs.extend(c.poll(now).0);
        }
        assert!(c.cwnd >= 2 * iw, "{}", c.cwnd);
        assert!(c.srtt.is_some());
    }

    #[test]
    fn fast_retransmit_on_three_dupacks() {
        let (mut c, mut s) = pair();
        c.cwnd = 10_000;
        c.write(&vec![1u8; 6000]);
        let (segs, _) = c.poll(20 * MS);
        assert_eq!(segs.len(), 6);
        // the first segment is lost
        let mut dup = Vec::new();
        for sg in &segs[1..] {
            dup.extend(s.on_segment(sg, 30 * MS).0);
        }
        assert_eq!(dup.len(), 5);
        assert!(dup.iter().all(|a| a.ack == segs[0].seq));
        let mut re = Vec::new();
        let mut infos = Vec::new();
        for a in &dup {
            let (o, ev) = c.on_segment(a, 40 * MS);
            re.extend(o);
            infos.extend(ev);
        }
        assert_eq!(re.len(), 1);
        assert_eq!(re[0].seq, segs[0].seq);
        assert!(c.recover.is_some());
        assert!(infos.iter().any(|e| matches!(e, TcpEvent::Info(t) if t.contains("高速再送"))));
        let (acks, ev) = s.on_segment(&re[0], 50 * MS);
        let data: usize = ev.iter().map(|e| if let TcpEvent::Data(d) = e { d.len() } else { 0 }).sum();
        assert_eq!(data, 6000);
        c.on_segment(&acks[0], 60 * MS);
        assert!(c.recover.is_none());
        assert!(c.buf.is_empty());
    }

    #[test]
    fn retransmits_after_timeout() {
        let (mut c, mut s) = pair();
        c.write(b"abc");
        let (_lost, _) = c.poll(20 * MS);
        let (re, ev) = c.poll(20 * MS + c.rto + 1);
        assert_eq!(re.len(), 1);
        assert!(ev.iter().any(|e| matches!(e, TcpEvent::Info(t) if t.contains("タイムアウト"))));
        assert_eq!(c.cwnd, c.mss);
        let (_, ev) = s.on_segment(&re[0], SEC * 3);
        assert_eq!(ev, vec![TcpEvent::Data(b"abc".to_vec())]);
    }

    #[test]
    fn zero_window_stops_sender() {
        let (mut c, mut s) = pair();
        s.rcv_buf = 0;
        let (a, _) = s.poll(0);
        assert!(a.is_empty());
        let mut z = s.ack_seg();
        z.window = 0;
        c.on_segment(&z, 20 * MS);
        c.write(b"data");
        let (segs, _) = c.poll(30 * MS);
        assert!(segs.is_empty());
        let (probe, ev) = c.poll(30 * MS + 10 * SEC);
        assert_eq!(probe.len(), 1);
        assert_eq!(probe[0].payload.len(), 1);
        assert!(!ev.is_empty());
    }
}
