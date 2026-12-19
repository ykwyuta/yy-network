//! BGP-4 (placeholder, filled in below).
use crate::ipnode::IpNode;
use crate::rib::RibRoute;

impl IpNode {
    pub(crate) fn bgp_rib(&self) -> Vec<RibRoute> {
        vec![]
    }
}
