//! A compact TCP implementation: 3-way handshake, sequence/ack tracking,
//! go-back-N retransmission, graceful close (FIN) and reset (RST).

use crate::packet::{TcpFlags, TcpSegment};
use crate::{SimTime, MS, SEC};
use std::net::Ipv4Addr;

pub const MSS: usize = 1000;
const WINDOW: u16 = 64240;
const MAX_INFLIGHT: usize = 8 * MSS;
const RTO: SimTime = 1500 * MS;
const MAX_RETRIES: u32 = 6;
const TIME_WAIT: SimTime = 2 * SEC;

/// (local ip, local port, remote ip, remote port)
pub type ConnKey = (Ipv4Addr, u16, Ipv4Addr, u16);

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
    /// Number of bytes of `buf` already transmitted.
    pub sent: usize,
    pub close_requested: bool,
    pub fin_sent: bool,
    pub fin_acked: bool,
    rto_at: Option<SimTime>,
    retries: u32,
    time_wait_until: SimTime,
    pub bytes_in: u64,
    pub bytes_out: u64,
}

impl TcpConn {
    fn base(key: ConnKey, iss: u32, state: TcpState) -> Self {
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
            rto_at: None,
            retries: 0,
            time_wait_until: 0,
            bytes_in: 0,
            bytes_out: 0,
        }
    }

    fn seg(&self, seq: u32, flags: u8, payload: Vec<u8>) -> TcpSegment {
        TcpSegment {
            src_port: self.key.1,
            dst_port: self.key.3,
            seq,
            ack: if flags & TcpFlags::ACK != 0 { self.rcv_nxt } else { 0 },
            flags: TcpFlags(flags),
            window: WINDOW,
            payload,
        }
    }

    /// Active open: returns the connection and the SYN to send.
    pub fn connect(key: ConnKey, iss: u32, now: SimTime) -> (Self, TcpSegment) {
        let mut c = Self::base(key, iss, TcpState::SynSent);
        c.rto_at = Some(now + RTO);
        let syn = c.seg(iss, TcpFlags::SYN, vec![]);
        (c, syn)
    }

    /// Passive open on receipt of a SYN: returns the connection and SYN+ACK.
    pub fn accept(key: ConnKey, iss: u32, syn: &TcpSegment, now: SimTime) -> (Self, TcpSegment) {
        let mut c = Self::base(key, iss, TcpState::SynRcvd);
        c.rcv_nxt = syn.seq.wrapping_add(1);
        c.rto_at = Some(now + RTO);
        let sa = c.seg(iss, TcpFlags::SYN | TcpFlags::ACK, vec![]);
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
        let seq = self.snd_una.wrapping_add(self.sent as u32);
        self.seg(seq, TcpFlags::RST | TcpFlags::ACK, vec![])
    }

    fn set_state(&mut self, s: TcpState, ev: &mut Vec<TcpEvent>) {
        if self.state != s {
            ev.push(TcpEvent::StateChange(self.state, s));
            self.state = s;
        }
    }

    fn data_seq_base(&self) -> u32 {
        self.snd_una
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
                if s.flags.has(TcpFlags::SYN)
                    && s.flags.has(TcpFlags::ACK)
                    && s.ack == self.iss.wrapping_add(1)
                {
                    self.rcv_nxt = s.seq.wrapping_add(1);
                    self.snd_una = self.iss.wrapping_add(1);
                    self.set_state(TcpState::Established, &mut ev);
                    self.rto_at = None;
                    self.retries = 0;
                    out.push(self.seg(self.snd_una, TcpFlags::ACK, vec![]));
                    ev.push(TcpEvent::Opened);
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
            out.push(self.seg(self.snd_una.wrapping_add(self.sent as u32), TcpFlags::ACK, vec![]));
            return (out, ev);
        }

        // ACK processing
        if s.flags.has(TcpFlags::ACK) {
            let acked = s.ack.wrapping_sub(self.snd_una) as i32;
            if acked > 0 {
                let acked = acked as usize;
                let data_acked = acked.min(self.sent);
                self.buf.drain(..data_acked);
                self.sent -= data_acked;
                self.snd_una = self.snd_una.wrapping_add(data_acked as u32);
                if self.fin_sent && acked > data_acked && self.buf.is_empty() {
                    self.fin_acked = true;
                }
                self.retries = 0;
                self.rto_at = if self.sent > 0 || (self.fin_sent && !self.fin_acked) {
                    Some(now + RTO)
                } else {
                    None
                };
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
            }
        }

        // Data
        let mut need_ack = false;
        if !s.payload.is_empty() {
            need_ack = true;
            if s.seq == self.rcv_nxt
                && matches!(self.state, TcpState::Established | TcpState::FinWait1 | TcpState::FinWait2)
            {
                self.rcv_nxt = self.rcv_nxt.wrapping_add(s.payload.len() as u32);
                self.bytes_in += s.payload.len() as u64;
                ev.push(TcpEvent::Data(s.payload.clone()));
            }
        }

        // FIN
        if s.flags.has(TcpFlags::FIN) {
            need_ack = true;
            let fin_seq = s.seq.wrapping_add(s.payload.len() as u32);
            if fin_seq == self.rcv_nxt {
                self.rcv_nxt = self.rcv_nxt.wrapping_add(1);
                match self.state {
                    TcpState::Established => {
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
        if need_ack {
            let seq = self.snd_una.wrapping_add(self.sent as u32).wrapping_add(self.fin_sent as u32);
            out.push(self.seg(seq, TcpFlags::ACK, vec![]));
        }
        (out, ev)
    }

    /// Transmit pending data / FIN and run the retransmission timer.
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
            TcpState::Closed | TcpState::FinWait2 => return (out, ev),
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
                let backoff = RTO << self.retries.min(4);
                self.rto_at = Some(now + backoff);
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
                        // go-back-N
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

        // Data
        while self.sent < self.buf.len() && self.sent < MAX_INFLIGHT {
            let end = (self.sent + MSS).min(self.buf.len());
            let chunk = self.buf[self.sent..end].to_vec();
            let seq = self.data_seq_base().wrapping_add(self.sent as u32);
            let flags = TcpFlags::ACK | if end == self.buf.len() { TcpFlags::PSH } else { 0 };
            self.bytes_out += chunk.len() as u64;
            out.push(self.seg(seq, flags, chunk));
            self.sent = end;
            if self.rto_at.is_none() {
                self.rto_at = Some(now + RTO);
            }
        }

        // FIN
        if self.close_requested && self.sent == self.buf.len() && !self.fin_sent && !self.fin_acked {
            let seq = self.data_seq_base().wrapping_add(self.sent as u32);
            out.push(self.seg(seq, TcpFlags::FIN | TcpFlags::ACK, vec![]));
            self.fin_sent = true;
            if self.rto_at.is_none() {
                self.rto_at = Some(now + RTO);
            }
            match self.state {
                TcpState::Established => self.set_state(TcpState::FinWait1, &mut ev),
                TcpState::CloseWait => self.set_state(TcpState::LastAck, &mut ev),
                _ => {}
            }
        }
        (out, ev)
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
    Some(TcpSegment {
        src_port: s.dst_port,
        dst_port: s.src_port,
        seq,
        ack,
        flags: TcpFlags(flags),
        window: 0,
        payload: vec![],
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(a: u8, pa: u16, b: u8, pb: u16) -> ConnKey {
        (Ipv4Addr::new(10, 0, 0, a), pa, Ipv4Addr::new(10, 0, 0, b), pb)
    }

    #[test]
    fn handshake_data_close() {
        let (mut c, syn) = TcpConn::connect(key(1, 5000, 2, 80), 100, 0);
        let (mut s, synack) = TcpConn::accept(key(2, 80, 1, 5000), 900, &syn, 0);
        let (acks, ev) = c.on_segment(&synack, 1);
        assert!(ev.contains(&TcpEvent::Opened));
        let (_, ev) = s.on_segment(&acks[0], 2);
        assert!(ev.contains(&TcpEvent::Opened));
        c.write(b"hello");
        let (segs, _) = c.poll(3);
        assert_eq!(segs.len(), 1);
        let (acks, ev) = s.on_segment(&segs[0], 4);
        assert_eq!(ev, vec![TcpEvent::Data(b"hello".to_vec())]);
        c.on_segment(&acks[0], 5);
        assert!(c.buf.is_empty());
        // client closes
        c.close();
        let (fin, _) = c.poll(6);
        let (r, ev) = s.on_segment(&fin[0], 7);
        assert!(ev.contains(&TcpEvent::PeerClosed));
        c.on_segment(&r[0], 8);
        assert_eq!(c.state, TcpState::FinWait2);
        s.close();
        let (fin2, _) = s.poll(9);
        let (r2, _) = c.on_segment(&fin2[0], 10);
        assert_eq!(c.state, TcpState::TimeWait);
        let (_, ev) = s.on_segment(&r2[0], 11);
        assert!(ev.contains(&TcpEvent::Closed));
        assert_eq!(s.state, TcpState::Closed);
    }

    #[test]
    fn retransmits_lost_data() {
        let (mut c, syn) = TcpConn::connect(key(1, 5000, 2, 80), 1, 0);
        let (mut s, synack) = TcpConn::accept(key(2, 80, 1, 5000), 2, &syn, 0);
        let (acks, _) = c.on_segment(&synack, 0);
        s.on_segment(&acks[0], 0);
        c.write(b"abc");
        let (_lost, _) = c.poll(0);
        let (re, _) = c.poll(RTO + 1);
        assert_eq!(re.len(), 1);
        let (_, ev) = s.on_segment(&re[0], RTO + 2);
        assert_eq!(ev, vec![TcpEvent::Data(b"abc".to_vec())]);
    }
}
