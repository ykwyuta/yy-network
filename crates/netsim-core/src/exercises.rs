//! Built-in troubleshooting exercises. Grading runs on a fresh copy of the
//! current configuration through the same terminal and forwarding code.

use crate::nat::NatProto;
use crate::packet::{IcmpPacket, IpPayload};
use crate::presets::NetBuilder;
use crate::{
    fmt_time, presets, DeviceId, DeviceType, LinkId, Network, SimTime, TraceStatus, MS, SEC,
};
use std::net::Ipv4Addr;

#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum Exercise {
    Dns,
    UdpNat,
    Ospf,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Check {
    pub label: &'static str,
    pub passed: bool,
    pub detail: String,
}

impl Exercise {
    pub const ALL: [Self; 3] = [Self::Dns, Self::UdpNat, Self::Ospf];

    pub fn title(self) -> &'static str {
        match self {
            Self::Dns => "初級 · DNS と HTTPS を復旧する",
            Self::UdpNat => "中級 · NAT 越しの UDP を復旧する",
            Self::Ospf => "上級 · OSPF の迂回と復旧時間を測る",
        }
    }

    pub fn objective(self) -> &'static str {
        match self {
            Self::Dns => "HTTP サーバには IP アドレスで到達できます。https.web.test の名前解決と HTTPS を復旧させてください。",
            Self::UdpNat => "ExtDNS から R1 の公開ポート 7007 に TCP では到達します。UDP Echo を同じポートで復旧させてください。",
            Self::Ospf => "PC1 と PC3 は最初 R2 経由で通信します。R1–R2 を切断し、R4 への迂回と通信の復旧時間を確認してください。",
        }
    }

    pub fn hints(self) -> &'static [&'static str] {
        match self {
            Self::Dns => &[
                "Client で HTTP の IP 直指定と、dig https.web.test A の結果を比べます。",
                "HTTPServer と HTTPSServer の IP アドレスを確認し、DNS の A レコードと照合します。",
                "TerminalServer の DNS レコード https.web.test を 192.0.2.43 に変更します。",
            ],
            Self::UdpNat => &[
                "ExtDNS で nc -zv 203.0.113.1 7007 と udp 203.0.113.1 7007 hello を比べます。",
                "R1 の NAT ポート転送設定で、TCP と UDP の行を別々に確認します。",
                "R1 に UDP の外側 7007 → 192.168.1.10 のポート 7 を追加します。",
            ],
            Self::Ospf => &[
                "PC1 で traceroute -n 192.168.3.11 を実行し、切断前の経路を記録します。",
                "「R1–R2 を切断」かケーブルの設定を使い、再度 traceroute を実行します。",
                "迂回側の R1–R4–R3 が Up で、OSPF が有効か確認します。復旧時間は採点結果に表示されます。",
            ],
        }
    }

    pub fn terminal_device(self, net: &Network) -> Option<DeviceId> {
        net.device_by_name(match self {
            Self::Dns => "Client",
            Self::UdpNat => "ExtDNS",
            Self::Ospf => "PC1",
        })
    }

    pub fn build(self) -> Network {
        match self {
            Self::Dns => {
                let mut net = presets::build("case-web");
                let switch = net.device_by_name("SW1").unwrap();
                let client = net.dev(DeviceType::Pc, "Client", 360.0, 465.0);
                net.addr(client, 0, "192.0.2.20/24");
                net.link(client, 0, switch, 3);
                net.ip_mut(client).unwrap().dns_server = Some(Ipv4Addr::new(192, 0, 2, 10));
                net
            }
            Self::UdpNat => {
                let mut net = presets::build("nat");
                let router = net.device_by_name("R1").unwrap();
                net.ip_mut(router)
                    .unwrap()
                    .port_forwards
                    .retain(|r| r.proto != NatProto::Udp);
                net
            }
            Self::Ospf => {
                let mut net = presets::build("ospf");
                for (name, iface) in [("R1", 1), ("R2", 2), ("R2", 1), ("R3", 2)] {
                    let id = net.device_by_name(name).unwrap();
                    net.ip_mut(id).unwrap().ifaces[iface].ospf_cost = 5;
                }
                let host = net.device_by_name("PC3").unwrap();
                let services = &mut net.ip_mut(host).unwrap().services;
                services.echo = true;
                services.http = true;
                net
            }
        }
    }

    pub fn fault_link(self, net: &Network) -> Option<LinkId> {
        if self != Self::Ospf {
            return None;
        }
        let (r1, r2) = (net.device_by_name("R1")?, net.device_by_name("R2")?);
        net.links
            .values()
            .find(|l| (l.a.0, l.b.0) == (r1, r2) || (l.b.0, l.a.0) == (r1, r2))
            .map(|l| l.id)
    }

    pub fn grade(self, mut net: Network) -> Vec<Check> {
        net.sync_bridge(false);
        net.reset_runtime();
        let Some(source) = self.terminal_device(&net) else {
            return vec![check("演習端末", false, "演習で使う端末が見つかりません")];
        };
        match self {
            Self::Dns => {
                let (_, dns) = run(&mut net, source, "dig https.web.test A", 12 * SEC);
                let (_, https) = run(
                    &mut net,
                    source,
                    "curl -I https://https.web.test/",
                    20 * SEC,
                );
                vec![
                    check(
                        "DNS A レコード",
                        dns.lines().any(|l| l.contains("192.0.2.43")),
                        last_line(&dns),
                    ),
                    check(
                        "名前で HTTPS 200 を取得",
                        http_ok(&https),
                        last_line(&https),
                    ),
                ]
            }
            Self::UdpNat => {
                let (_, udp) = run(
                    &mut net,
                    source,
                    "udp 203.0.113.1 7007 yy-nat-check",
                    10 * SEC,
                );
                let nat = net.rt.logs.iter().any(|l| {
                    l.layer == crate::Layer::Nat
                        && l.text.contains("192.168.1.10:7")
                        && l.text.contains("203.0.113.1:7007")
                });
                vec![
                    check("NAT ポート変換", nat, "203.0.113.1:7007 → 192.168.1.10:7"),
                    check(
                        "UDP Echo 応答",
                        udp_ok(&udp, "yy-nat-check"),
                        last_line(&udp),
                    ),
                ]
            }
            Self::Ospf => self.grade_ospf(&mut net, source),
        }
    }

    fn grade_ospf(self, net: &mut Network, source: DeviceId) -> Vec<Check> {
        let Some(link) = self.fault_link(net) else {
            return vec![check("R1–R2", false, "対象のケーブルが見つかりません")];
        };
        if net.links[&link].up {
            return vec![check(
                "R1–R2 の切断",
                false,
                "R1–R2 を切断してから採点します",
            )];
        }
        let r1 = net.device_by_name("R1").unwrap();
        let target = Ipv4Addr::new(192, 168, 3, 11);
        let route = |n: &Network| {
            n.devices
                .get(&r1)?
                .ip
                .as_ref()?
                .lookup(target)
                .map(|r| r.next_hop)
        };
        net.links.get_mut(&link).unwrap().up = true;
        net.advance_to(30 * SEC);
        let primary = route(net) == Some(Ipv4Addr::new(10, 0, 12, 2));
        let baseline = compare_transport(net, source);
        let cut = net.rt.now;
        net.links.get_mut(&link).unwrap().up = false;
        net.ping(source, target, 30);
        let mut reply = None;
        let mut detour = false;
        for elapsed in (100..=30_000).step_by(100) {
            net.advance_to(cut + elapsed * MS);
            detour = route(net) == Some(Ipv4Addr::new(10, 0, 41, 1));
            if detour {
                reply = net
                    .rt
                    .trace
                    .iter()
                    .filter(|p| p.t_start >= cut)
                    .filter(|p| p.to.0 == source && p.status == TraceStatus::Delivered)
                    .filter(|p| {
                        p.frame.ipv4().is_some_and(|ip| {
                            ip.src == target
                                && matches!(
                                    ip.payload,
                                    IpPayload::Icmp(IcmpPacket::EchoReply { .. })
                                )
                        })
                    })
                    .map(|p| p.t_end)
                    .min();
            }
            if reply.is_some() {
                break;
            }
        }
        let backup = compare_transport(net, source);
        let comparison = |tcp: bool| {
            let (before, after) = if tcp {
                (baseline.0, backup.0)
            } else {
                (baseline.1, backup.1)
            };
            let format = |ms: Option<SimTime>| {
                ms.map_or_else(|| "応答なし".into(), |us| format!("{} s", fmt_time(us)))
            };
            format!("切断前 {} / 迂回後 {}", format(before), format(after))
        };
        vec![
            check("切断前の経路", primary, "R1 → R2 → R3"),
            check("代替経路", detour, "R1 → R4 → R3"),
            check(
                "PC1 ↔ PC3 の復旧",
                reply.is_some(),
                reply.map_or_else(
                    || "切断後 30 s 以内に Echo Reply がありません".into(),
                    |t| {
                        format!(
                            "切断から最初の Echo Reply まで {} s（仮想時刻）",
                            fmt_time(t - cut)
                        )
                    },
                ),
            ),
            check(
                "TCP / HTTP 比較",
                baseline.0.is_some() && backup.0.is_some(),
                comparison(true),
            ),
            check(
                "UDP Echo 比較",
                baseline.1.is_some() && backup.1.is_some(),
                comparison(false),
            ),
        ]
    }
}

fn check(label: &'static str, passed: bool, detail: impl Into<String>) -> Check {
    Check {
        label,
        passed,
        detail: detail.into(),
    }
}

fn last_line(output: &str) -> &str {
    output
        .lines()
        .rev()
        .find(|l| !l.trim().is_empty() && !l.contains(" $ "))
        .unwrap_or("応答なし")
}

fn run(net: &mut Network, source: DeviceId, command: &str, limit: SimTime) -> (SimTime, String) {
    net.terminal_command(source, "clear");
    net.terminal_command(source, command);
    let start = net.rt.now;
    while net.rt.now - start < limit && terminal(net, source).is_some_and(|term| term.busy) {
        net.advance_to(net.rt.now + 10 * MS);
    }
    let result = terminal(net, source)
        .map(|term| term.transcript())
        .unwrap_or_default();
    (net.rt.now - start, result)
}

fn terminal(net: &Network, source: DeviceId) -> Option<&crate::terminal::Terminal> {
    Some(&net.devices.get(&source)?.ip.as_ref()?.rt.terminal)
}

fn http_ok(output: &str) -> bool {
    output.lines().any(|l| l.starts_with("HTTP/1.1 200 "))
}

fn udp_ok(output: &str, payload: &str) -> bool {
    output
        .lines()
        .any(|l| l.starts_with("UDP ") && l.ends_with(payload))
}

fn compare_transport(net: &mut Network, source: DeviceId) -> (Option<SimTime>, Option<SimTime>) {
    let (tcp, http) = run(net, source, "curl -I http://192.168.3.11/", 15 * SEC);
    let (udp, echo) = run(net, source, "udp 192.168.3.11 7 yy-ospf-check", 10 * SEC);
    (
        http_ok(&http).then_some(tcp),
        udp_ok(&echo, "yy-ospf-check").then_some(udp),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::nat::PortForward;

    #[test]
    fn dns_exercise_requires_correct_address_and_https() {
        let exercise = Exercise::Dns;
        let broken = exercise.grade(exercise.build());
        assert!(broken.iter().all(|check| !check.passed), "{broken:?}");
        let mut net = exercise.build();
        let dns = net.device_by_name("TerminalServer").unwrap();
        net.ip_mut(dns)
            .unwrap()
            .dns_records
            .iter_mut()
            .find(|record| record.name == "https.web.test")
            .unwrap()
            .value = "192.0.2.43".into();
        let fixed = exercise.grade(net);
        assert!(fixed.iter().all(|check| check.passed), "{fixed:?}");
    }

    #[test]
    fn udp_nat_exercise_requires_port_forward_and_reports_both_paths() {
        use crate::observability::Direction;
        let exercise = Exercise::UdpNat;
        let broken = exercise.grade(exercise.build());
        assert!(broken.iter().all(|check| !check.passed), "{broken:?}");
        let mut net = exercise.build();
        let r1 = net.device_by_name("R1").unwrap();
        net.ip_mut(r1).unwrap().port_forwards.push(PortForward {
            proto: NatProto::Udp,
            outside_port: 7007,
            inside_ip: "192.168.1.10".parse().unwrap(),
            inside_port: 7,
        });
        let source = exercise.terminal_device(&net).unwrap();
        let target = net.device_by_name("WebServer").unwrap();
        net.terminal_command(source, "udp 203.0.113.1 7007 hop-test");
        net.advance_to(SEC);
        let hops = net.command_hops(source);
        for direction in [Direction::Request, Direction::Response] {
            assert!(
                hops.iter().any(|(id, dir)| {
                    let p = net.trace_get(*id).unwrap();
                    *dir == direction && (p.from.0 == target || p.to.0 == target)
                }),
                "{direction:?} absent from {hops:?}"
            );
        }
        let fixed = exercise.grade(net);
        assert!(fixed.iter().all(|check| check.passed), "{fixed:?}");
    }

    #[test]
    fn ospf_exercise_measures_recovery_over_the_backup_path() {
        let exercise = Exercise::Ospf;
        let initial = exercise.grade(exercise.build());
        assert_eq!(initial.len(), 1);
        assert!(!initial[0].passed);
        let mut net = exercise.build();
        let link = exercise.fault_link(&net).unwrap();
        net.links.get_mut(&link).unwrap().up = false;
        let graded = exercise.grade(net);
        assert!(graded.iter().all(|check| check.passed), "{graded:?}");
    }

    #[test]
    fn command_hops_report_a_lost_frame_and_do_not_report_a_reply() {
        use crate::observability::Direction;
        let exercise = Exercise::Dns;
        let mut net = exercise.build();
        let device = exercise.terminal_device(&net).unwrap();
        let link = net
            .links
            .values()
            .find(|l| [l.a.0, l.b.0].contains(&device))
            .unwrap()
            .id;
        net.terminal_command(device, "ping -c 1 192.0.2.80");
        net.advance_to(SEC);
        net.links.get_mut(&link).unwrap().loss_percent = 100.0;
        net.terminal_command(device, "ping -c 1 192.0.2.80");
        net.advance_to(2 * SEC);
        let hops = net.command_hops(device);
        assert!(hops
            .iter()
            .any(|(id, direction)| *direction == Direction::Request
                && net
                    .trace_get(*id)
                    .is_some_and(|frame| matches!(&frame.status, TraceStatus::Dropped(_)))));
        assert!(hops
            .iter()
            .all(|(_, direction)| *direction == Direction::Request));
    }
}
