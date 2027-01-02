//! What real devices keep while they are off and a network file must keep
//! too: mailboxes, addresses given to clients, print jobs and messages.

use crate::addr::MacAddr;
use crate::device::{Device, DeviceId};
use crate::guard::Learned;
use crate::leases::{Client, Lease};
use crate::mail::MailRuntime;
use crate::network::Network;
use crate::printing::PrintRuntime;
use crate::SimTime;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, VecDeque};
use std::net::{IpAddr, Ipv4Addr};

#[derive(Default, Serialize, Deserialize)]
#[serde(default)]
pub(crate) struct State {
    /// Times below count from the start of the simulation, so its clock goes on.
    now: SimTime,
    devices: BTreeMap<DeviceId, Saved>,
}

#[derive(Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
struct Saved {
    #[serde(skip_serializing_if = "Option::is_none")]
    mail: Option<MailRuntime>,
    #[serde(skip_serializing_if = "Option::is_none")]
    printing: Option<PrintRuntime>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    leases: Vec<(MacAddr, Lease)>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    clients: Vec<(usize, Client)>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    snooped: Vec<Learned>,
    #[serde(skip_serializing_if = "VecDeque::is_empty")]
    syslog: VecDeque<(SimTime, Ipv4Addr, String)>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    ssh_known: Vec<(IpAddr, [u8; 32])>,
}

impl Saved {
    fn of(d: &Device) -> Saved {
        let mut s = Saved { snooped: d.switch.as_ref().map_or(vec![], |s| s.guard.rt.leases.clone()), ..Default::default() };
        if let Some(ip) = &d.ip {
            let (mail, printing) = (&ip.rt.desk.mail, &ip.rt.desk.printing);
            s.mail = (!mail.is_empty()).then(|| mail.clone());
            s.printing = (!printing.queue.is_empty() || !printing.done.is_empty()).then(|| printing.clone());
            s.leases = ip.rt.leases.iter().map(|(m, l)| (*m, l.clone())).collect();
            s.leases.sort_by_key(|l| l.0);
            s.clients = ip.rt.dhcp_clients.iter().filter(|(n, c)| c.holds() && ip.ifaces.get(**n).is_some_and(|i| i.addr.is_some())).map(|(n, c)| (*n, c.clone())).collect();
            s.clients.sort_by_key(|c| c.0);
            s.syslog = ip.rt.manage.syslog.clone();
            s.ssh_known = ip.rt.desk.ssh_known.iter().map(|(a, k)| (*a, *k)).collect();
        }
        s
    }

    fn put(self, d: &mut Device) {
        if let Some(sw) = &mut d.switch {
            sw.guard.rt.leases = self.snooped;
        }
        let Some(ip) = &mut d.ip else { return };
        ip.rt.desk.mail = self.mail.unwrap_or_default();
        ip.rt.desk.printing = self.printing.unwrap_or_default();
        ip.rt.leases = self.leases.into_iter().collect();
        ip.rt.dhcp_clients = self.clients.into_iter().filter(|c| c.0 < ip.ifaces.len()).collect();
        ip.rt.manage.syslog = self.syslog;
        ip.rt.desk.ssh_known = self.ssh_known.into_iter().collect();
    }
}

#[derive(Serialize)]
struct Whole<'a> {
    #[serde(flatten)]
    net: &'a Network,
    #[serde(skip_serializing_if = "Option::is_none")]
    state: Option<State>,
}

#[derive(Deserialize)]
struct Rest {
    #[serde(default)]
    state: State,
}

impl Network {
    /// Settings, and what the devices keep.
    pub fn to_json(&self) -> String {
        let devices: BTreeMap<_, _> = self.devices.iter().map(|(id, d)| (*id, Saved::of(d))).filter(|s| s.1 != Saved::default()).collect();
        let state = (!devices.is_empty()).then_some(State { now: self.rt.now, devices });
        serde_json::to_string_pretty(&Whole { net: self, state }).unwrap_or_default()
    }

    /// Settings only.
    pub fn config_json(&self) -> String {
        serde_json::to_string_pretty(self).unwrap_or_default()
    }

    pub fn from_json(s: &str) -> Result<Network, String> {
        let mut n: Network = serde_json::from_str(s).map_err(|e| e.to_string())?;
        let rest: Rest = serde_json::from_str(s).map_err(|e| e.to_string())?;
        n.rebuild();
        n.rt.now = rest.state.now;
        for (id, s) in rest.state.devices {
            if let Some(d) = n.devices.get_mut(&id) {
                s.put(d);
            }
        }
        Ok(n)
    }
}
