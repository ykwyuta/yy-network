//! IPv6 (work in progress).

use crate::device::Ctx;
use crate::ipnode::{IpNode, RouteHit};
use crate::packet::TcpSegment;
use std::net::Ipv6Addr;

impl IpNode {
    pub(crate) fn send_tcp6(&mut self, _ctx: &mut Ctx, _src: Ipv6Addr, _dst: Ipv6Addr, _seg: TcpSegment) {}
    pub fn lookup6(&self, _dst: Ipv6Addr) -> Option<RouteHit> {
        None
    }
}
