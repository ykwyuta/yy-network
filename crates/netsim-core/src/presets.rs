//! Sample topologies.

use crate::acl::{Acl, AclAction, AclProto, AclRule};
use crate::addr::Ipv4Cidr;
use crate::bridge::BridgeMapping;
use crate::device::{DeviceId, DeviceType};
use crate::ipnode::{DhcpPool, L3Iface, StaticRoute};
use crate::resolver::{DnsRecord, RecordType};
use crate::nat::{NatProto, NatSide, PortForward};
use crate::network::Network;
use crate::switch::PortMode;
use std::net::Ipv4Addr;

pub const PRESETS: &[(&str, &str)] = &[
    ("nat", "NAT + 外部公開 (実PCのブラウザ/telnetから接続)"),
    ("iptables", "iptables: LinuxルータでLAN / DMZ / WANを守る (フィルタ・NAT・公開サーバ)"),
    ("office", "社内LAN: 社員は802.1Xで部署別VLANへ・来客はWebログイン・壁のあるフロア"),
    ("company", "社内LAN 有線編: ドメイン・共有・印刷・メール・IP電話・監視カメラ・機器の監視"),
    ("cloud", "クラウド: Entra ID 風のサインイン (OIDC / SAML・多要素認証・条件付きアクセス) と SWG"),
    ("lan", "基本: スイッチで繋いだLAN"),
    ("web", "Web: HTTP / HTTPS サーバとターミナル"),
    ("case-lan", "演習1・初級: つながらない受付PC"),
    ("case-web", "演習2・中級: 迷子のHTTPS"),
    ("case-ospf", "演習3・上級: 使われない最短経路"),
    ("routing", "ルーティング: 3つのネットワークと2台のルータ"),
    ("vlan", "VLAN + ルータ・オン・ア・スティック"),
    ("l3fw", "L3スイッチ + ファイアウォール(ACL/ステートフル)"),
    ("hub", "ハブとスイッチの違い"),
    ("stp", "STP: ループのあるスイッチ網 (スパニングツリー)"),
    ("pvst", "Rapid-PVST+: VLANごとのスパニングツリーで負荷分散"),
    ("mstp", "MSTP: VLANをインスタンスにまとめて負荷分散 (リージョン)"),
    ("ospf", "OSPF: 4台のルータが経路を交換"),
    ("ospf-area", "OSPF マルチエリア: DR/BDR選出・ABR・外部経路"),
    ("rip", "RIPv2: 距離ベクタ型ルーティングとポイズンリバース"),
    ("ospf-vlink", "OSPF 仮想リンク: バックボーンに直結しないエリア2をエリア1経由で接続"),
    ("bgp", "BGP-4: 3つのAS間の経路交換 (eBGP / iBGP / 最適経路選択)"),
    ("redundancy", "冗長化: VRRPでゲートウェイを二重化、LACPでリンクを束ねる"),
    ("lb", "ロードバランサ: L4 / L7 (HTTPS終端・Cookie・パス振り分け)"),
    ("security", "セキュリティ: IPS・WAF・IDS (ミラーポート) で攻撃を防ぐ"),
    ("proxy", "プロキシとファイルサーバ: サイト制限・キャッシュ・FTP / TFTP"),
    ("domain", "実機のドメイン参加: 本物の Windows PC を WireGuard で社内につなぎ、ドメインに参加させる"),
    ("vpn", "VPN: 拠点間 IPsec と、出張先からの WireGuard"),
    ("vxlan", "VXLAN: 離れた2か所を1つのL2ネットワークにする"),
    ("wifi", "無線LAN: コントローラ・AP 2台・ローミング・来客用SSID"),
];

pub fn build(name: &str) -> Network {
    match name {
        "iptables" => iptables(),
        "lan" => lan(),
        "web" => web(),
        "case-lan" => lan_outage(),
        "case-web" => https_outage(),
        "case-ospf" => ospf_area_mismatch(),
        "routing" => routing(),
        "vlan" => vlan(),
        "l3fw" => l3fw(),
        "hub" => hub(),
        "stp" => stp(),
        "ospf" => ospf(),
        "ospf-area" => ospf_area(),
        "rip" => rip(),
        "bgp" => bgp(),
        "ospf-vlink" => ospf_vlink(),
        "pvst" => pvst(),
        "mstp" => mstp(),
        "redundancy" => crate::presets_equipment::redundancy(),
        "lb" => crate::presets_equipment::load_balancer(),
        "security" => crate::presets_equipment::security(),
        "proxy" => crate::presets_equipment::proxy_files(),
        "domain" => crate::presets_equipment::domain(),
        "vpn" => crate::presets_equipment::vpn(),
        "vxlan" => crate::presets_equipment::vxlan(),
        "office" => crate::presets_equipment::office(),
        "company" => crate::presets_equipment::company(),
        "cloud" => crate::presets_equipment::cloud(),
        "wifi" => crate::presets_equipment::wireless(),
        _ => nat(),
    }
}

pub(crate) fn ip(s: &str) -> Ipv4Addr {
    s.parse().unwrap()
}
pub(crate) fn cidr(s: &str) -> Ipv4Cidr {
    s.parse().unwrap()
}

/// Helpers for building topologies in code.
pub trait NetBuilder {
    fn dev(&mut self, t: DeviceType, name: &str, x: f32, y: f32) -> DeviceId;
    fn addr(&mut self, d: DeviceId, iface: usize, c: &str);
    fn gw(&mut self, d: DeviceId, gw: &str);
    fn link(&mut self, a: DeviceId, ap: usize, b: DeviceId, bp: usize);
}

impl NetBuilder for Network {
    fn dev(&mut self, t: DeviceType, name: &str, x: f32, y: f32) -> DeviceId {
        let id = self.add_device(t, [x, y]);
        self.devices.get_mut(&id).unwrap().name = name.to_string();
        id
    }
    fn addr(&mut self, d: DeviceId, iface: usize, c: &str) {
        self.ip_mut(d).unwrap().ifaces[iface].addr = Some(cidr(c));
    }
    fn gw(&mut self, d: DeviceId, g: &str) {
        self.ip_mut(d).unwrap().set_default_gateway(Some(ip(g)));
    }
    fn link(&mut self, a: DeviceId, ap: usize, b: DeviceId, bp: usize) {
        self.connect((a, ap), (b, bp)).unwrap();
    }
}

/// The rules of the "iptables" preset.
pub const IPTABLES_SAMPLE: &str = r#"#!/bin/sh
# Linux ルータ: Gi0/0 = WAN, Gi0/1 = LAN, Gi0/2 = DMZ
WAN=Gi0/0
LAN=Gi0/1
DMZ=Gi0/2
WEB=192.168.20.80
WAN_IP=203.0.113.1

sysctl -w net.ipv4.ip_forward=1
iptables -F
iptables -t nat -F
iptables -X

# 既定は破棄
iptables -P INPUT DROP
iptables -P FORWARD DROP
iptables -P OUTPUT ACCEPT

# 破棄するパケットを記録するチェイン
iptables -N LOGDROP
iptables -A LOGDROP -m limit --limit 10/min --limit-burst 5 -j LOG --log-prefix "FW-DROP: "
iptables -A LOGDROP -j DROP

# ルータ自身への通信
iptables -A INPUT -i lo -j ACCEPT
iptables -A INPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
iptables -A INPUT -m conntrack --ctstate INVALID -j DROP
iptables -A INPUT -p icmp --icmp-type echo-request -j ACCEPT
iptables -A INPUT -i $LAN -p tcp --dport 23 -m comment --comment "管理はLANからだけ" -j ACCEPT
iptables -A INPUT -j LOGDROP

# 転送
iptables -A FORWARD -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
iptables -A FORWARD -i $LAN -j ACCEPT
iptables -A FORWARD -i $WAN -o $DMZ -d $WEB -p tcp -m multiport --dports 80,443 -j ACCEPT
iptables -A FORWARD -i $DMZ -o $LAN -j REJECT --reject-with icmp-admin-prohibited
iptables -A FORWARD -j LOGDROP

# NAT: 公開サーバ (DNAT) と、外へ出る通信 (MASQUERADE)
iptables -t nat -A PREROUTING -i $WAN -d $WAN_IP -p tcp --dport 80 -j DNAT --to-destination $WEB
iptables -t nat -A PREROUTING -i $WAN -d $WAN_IP -p tcp --dport 8443 -j DNAT --to-destination $WEB:443
iptables -t nat -A POSTROUTING -o $WAN -j MASQUERADE
"#;

fn iptables() -> Network {
    let mut n = Network::new();
    let client = n.dev(DeviceType::Pc, "Client", 110.0, 200.0);
    let outside = n.dev(DeviceType::Server, "WanServer", 110.0, 370.0);
    let wan = n.dev(DeviceType::Switch, "WAN", 290.0, 285.0);
    let fw = n.dev(DeviceType::Router, "FW", 470.0, 285.0);
    let lan = n.dev(DeviceType::Switch, "LAN", 640.0, 170.0);
    let dmz = n.dev(DeviceType::Switch, "DMZ", 640.0, 400.0);
    let pc1 = n.dev(DeviceType::Pc, "PC1", 810.0, 110.0);
    let pc2 = n.dev(DeviceType::Pc, "PC2", 810.0, 235.0);
    let web = n.dev(DeviceType::Server, "Web", 810.0, 400.0);
    n.addr(fw, 0, "203.0.113.1/24");
    n.addr(fw, 1, "192.168.10.1/24");
    n.addr(fw, 2, "192.168.20.1/24");
    n.ip_mut(fw).unwrap().services.telnet = true;
    for (d, a, gw) in [
        (client, "203.0.113.50/24", None),
        (outside, "203.0.113.80/24", None),
        (pc1, "192.168.10.11/24", Some("192.168.10.1")),
        (pc2, "192.168.10.12/24", Some("192.168.10.1")),
        (web, "192.168.20.80/24", Some("192.168.20.1")),
    ] {
        n.addr(d, 0, a);
        if let Some(gw) = gw {
            n.gw(d, gw);
        }
    }
    n.ip_mut(web).unwrap().services.http_message = "DMZ の公開サーバです。".into();
    for (i, sw) in [wan, lan, dmz].into_iter().enumerate() {
        n.link(fw, i, sw, 0);
    }
    n.link(client, 0, wan, 1);
    n.link(outside, 0, wan, 2);
    n.link(pc1, 0, lan, 1);
    n.link(pc2, 0, lan, 2);
    n.link(web, 0, dmz, 1);
    let r = n.ip_mut(fw).unwrap();
    let sample = crate::netfilter::parse::script(&r.firewall(), IPTABLES_SAMPLE);
    r.set_firewall(sample.host);
    n
}

fn web() -> Network {
    let mut n = Network::new();
    let terminal = n.dev(DeviceType::Server, "TerminalServer", 145.0, 280.0);
    let switch = n.dev(DeviceType::Switch, "SW1", 360.0, 280.0);
    let http = n.dev(DeviceType::Server, "HTTPServer", 590.0, 195.0);
    let https = n.dev(DeviceType::Server, "HTTPSServer", 590.0, 365.0);

    for (device, port, address) in [
        (terminal, 0, "192.0.2.10/24"),
        (http, 1, "192.0.2.80/24"),
        (https, 2, "192.0.2.43/24"),
    ] {
        n.addr(device, 0, address);
        n.link(device, 0, switch, port);
        n.ip_mut(device).unwrap().dns_server = Some(ip("192.0.2.10"));
    }
    let dns = n.ip_mut(terminal).unwrap();
    dns.services.http = false;
    dns.services.https = false;
    dns.services.dns = true;
    dns.dns_zones.push("web.test".into());
    dns.dns_records = vec![
        DnsRecord::a("http.web.test", ip("192.0.2.80")),
        DnsRecord::a("https.web.test", ip("192.0.2.43")),
    ];
    let http = &mut n.ip_mut(http).unwrap().services;
    http.https = false;
    http.http_message = "HTTP サーバからの応答です。".into();
    let https = &mut n.ip_mut(https).unwrap().services;
    https.http = false;
    https.https_names.push("https.web.test".into());
    https.http_message = "HTTPS サーバからの応答です。".into();
    n
}

fn lan_outage() -> Network {
    let mut n = lan();
    let pc = n.device_by_name("PC1").unwrap();
    let access_link = n.links.values_mut().find(|link| link.a.0 == pc || link.b.0 == pc).unwrap();
    access_link.up = false;
    n
}

fn https_outage() -> Network {
    let mut n = web();
    let dns = n.device_by_name("TerminalServer").unwrap();
    let node = n.ip_mut(dns).unwrap();
    let record = node.dns_records.iter_mut().find(|rr| rr.name == "https.web.test").unwrap();
    // The name leads to the HTTP-only server instead of the HTTPS server.
    record.value = "192.0.2.80".into();
    record.ttl = 15;
    n
}

fn ospf_area_mismatch() -> Network {
    let mut n = ospf();
    let r1 = n.device_by_name("R1").unwrap();
    let r2 = n.device_by_name("R2").unwrap();
    // Give the path through R2 a lower cost while leaving the R4 detour usable.
    n.ip_mut(r1).unwrap().ifaces[1].ospf_cost = 5;
    let peer = &mut n.ip_mut(r2).unwrap().ifaces[2];
    peer.ospf_cost = 5;
    peer.ospf_area = 1;
    n
}

fn nat() -> Network {
    let mut n = Network::new();
    let net = n.dev(DeviceType::Internet, "Internet", 120.0, 260.0);
    let r1 = n.dev(DeviceType::Router, "R1", 340.0, 260.0);
    let sw = n.dev(DeviceType::Switch, "SW1", 560.0, 260.0);
    let pc1 = n.dev(DeviceType::Pc, "PC1", 760.0, 140.0);
    let pc2 = n.dev(DeviceType::Pc, "PC2", 760.0, 260.0);
    let sv = n.dev(DeviceType::Server, "WebServer", 760.0, 390.0);
    let ext = n.dev(DeviceType::Server, "ExtDNS", 120.0, 440.0);
    n.addr(net, 0, "203.0.113.254/24");
    n.addr(net, 1, "198.51.100.1/24");
    n.addr(ext, 0, "198.51.100.53/24");
    n.gw(ext, "198.51.100.1");
    n.addr(r1, 0, "203.0.113.1/24");
    n.addr(r1, 1, "192.168.1.1/24");
    n.gw(r1, "203.0.113.254");
    n.addr(sv, 0, "192.168.1.10/24");
    n.gw(sv, "192.168.1.1");
    {
        let r = n.ip_mut(r1).unwrap();
        r.ifaces[0].nat = NatSide::Outside;
        r.ifaces[1].nat = NatSide::Inside;
        r.port_forwards = vec![
            PortForward { proto: NatProto::Tcp, outside_port: 8080, inside_ip: ip("192.168.1.10"), inside_port: 80 },
            PortForward { proto: NatProto::Tcp, outside_port: 2323, inside_ip: ip("192.168.1.10"), inside_port: 23 },
            PortForward { proto: NatProto::Tcp, outside_port: 7007, inside_ip: ip("192.168.1.10"), inside_port: 7 },
            PortForward { proto: NatProto::Udp, outside_port: 7007, inside_ip: ip("192.168.1.10"), inside_port: 7 },
        ];
        r.dhcp_pools.push(DhcpPool {
            iface: "Gi0/1".into(),
            start: ip("192.168.1.100"),
            end: ip("192.168.1.199"),
            gateway: Some(ip("192.168.1.1")),
            dns: Some(ip("192.168.1.1")),
            lease_secs: 86400, ..Default::default()
        });
    }
    for pc in [pc1, pc2] {
        n.ip_mut(pc).unwrap().ifaces[0].dhcp_client = true;
    }
    {
        // R1: DNS server for the LAN: authoritative for its own zones and a
        // caching resolver that walks the tree from the root for the rest
        use RecordType::*;
        let r = n.ip_mut(r1).unwrap();
        r.services.dns = true;
        r.dns_zones = vec!["lan".into(), "1.168.192.in-addr.arpa".into(), "yy-network.test".into()];
        r.dns_records = vec![
            DnsRecord::new("web.lan", A, "192.168.1.10"),
            DnsRecord::new("router.lan", A, "192.168.1.1"),
            DnsRecord::new("www.lan", Cname, "web.lan"),
            DnsRecord::new("lan", Mx, "10 web.lan"),
            DnsRecord::new("lan", Txt, "yy-network 社内LAN"),
            DnsRecord::new("10.1.168.192.in-addr.arpa", Ptr, "web.lan"),
            DnsRecord::new("1.1.168.192.in-addr.arpa", Ptr, "router.lan"),
            DnsRecord::new("www.yy-network.test", A, "203.0.113.1"),
        ];
        r.dns_root_hints = vec![ip("203.0.113.254")];
    }
    {
        // the "Internet" plays the root server and delegates example.com
        use RecordType::*;
        let i = n.ip_mut(net).unwrap();
        i.services.dns = true;
        i.dns_zones = vec![".".into()];
        i.dns_records = vec![
            DnsRecord::new("isp.example", A, "203.0.113.254"),
            DnsRecord::new("example.com", Ns, "ns1.example.com"),
            DnsRecord::new("ns1.example.com", A, "198.51.100.53"),
        ];
    }
    {
        // authoritative server for example.com
        use RecordType::*;
        let e = n.ip_mut(ext).unwrap();
        e.services.dns = true;
        e.services.http_message = "インターネット上の www.example.com (ExtDNS) からの応答です。".into();
        e.dns_zones = vec!["example.com".into()];
        e.dns_records = vec![
            DnsRecord::new("example.com", Ns, "ns1.example.com"),
            DnsRecord::new("ns1.example.com", A, "198.51.100.53"),
            DnsRecord::new("web.example.com", A, "198.51.100.53"),
            DnsRecord::new("www.example.com", Cname, "web.example.com"),
            DnsRecord::new("example.com", Mx, "10 mail.example.com"),
            DnsRecord::new("mail.example.com", A, "198.51.100.25"),
            DnsRecord::new("example.com", Txt, "v=spf1 mx -all"),
            DnsRecord::new("v6.example.com", Aaaa, "2001:db8::53"),
        ];
    }
    n.ip_mut(sv).unwrap().dns_server = Some(ip("192.168.1.1"));
    n.ip_mut(sv).unwrap().services.http_message =
        "インターネット → R1 (NAT: 203.0.113.1:8080 → 192.168.1.10:80) → SW1 → WebServer の経路で届きました。".into();
    {
        let i = n.ip_mut(net).unwrap();
        let m = |lp: u16, tp: u16| BridgeMapping {
            protocol: NatProto::Tcp,
            bind_all: false,
            listen_port: lp,
            target_ip: ip("203.0.113.1"),
            target_port: tp,
            enabled: true,
        };
        i.bridge = vec![
            m(8080, 8080), m(2323, 2323), m(7007, 7007), m(2300, 23),
            BridgeMapping { protocol: NatProto::Udp, ..m(7007, 7007) },
        ];
    }
    n.link(net, 0, r1, 0);
    n.link(net, 1, ext, 0);
    n.link(r1, 1, sw, 0);
    n.link(sw, 1, pc1, 0);
    n.link(sw, 2, pc2, 0);
    n.link(sw, 3, sv, 0);
    n
}

fn lan() -> Network {
    let mut n = Network::new();
    let sw = n.dev(DeviceType::Switch, "SW1", 400.0, 250.0);
    let names = ["PC1", "PC2", "PC3"];
    for (i, nm) in names.iter().enumerate() {
        let pc = n.dev(DeviceType::Pc, nm, 200.0 + i as f32 * 200.0, 430.0);
        n.addr(pc, 0, &format!("192.168.0.{}/24", 11 + i));
        n.link(sw, i, pc, 0);
    }
    let sv = n.dev(DeviceType::Server, "SV1", 400.0, 80.0);
    n.addr(sv, 0, "192.168.0.100/24");
    n.link(sw, 4, sv, 0);
    n
}

fn routing() -> Network {
    let mut n = Network::new();
    let r1 = n.dev(DeviceType::Router, "R1", 300.0, 250.0);
    let r2 = n.dev(DeviceType::Router, "R2", 560.0, 250.0);
    let s1 = n.dev(DeviceType::Switch, "SW1", 120.0, 250.0);
    let s2 = n.dev(DeviceType::Switch, "SW2", 760.0, 250.0);
    let pc1 = n.dev(DeviceType::Pc, "PC1", 60.0, 420.0);
    let pc2 = n.dev(DeviceType::Pc, "PC2", 180.0, 420.0);
    let sv = n.dev(DeviceType::Server, "SV1", 760.0, 420.0);
    n.addr(r1, 0, "10.1.0.1/24");
    n.addr(r1, 1, "10.0.12.1/30");
    n.addr(r2, 0, "10.0.12.2/30");
    n.addr(r2, 1, "10.2.0.1/24");
    n.ip_mut(r1).unwrap().routes.push(crate::ipnode::StaticRoute { dest: cidr("10.2.0.0/24"), next_hop: ip("10.0.12.2") });
    n.ip_mut(r2).unwrap().routes.push(crate::ipnode::StaticRoute { dest: cidr("10.1.0.0/24"), next_hop: ip("10.0.12.1") });
    n.addr(pc1, 0, "10.1.0.11/24");
    n.gw(pc1, "10.1.0.1");
    n.addr(pc2, 0, "10.1.0.12/24");
    n.gw(pc2, "10.1.0.1");
    n.addr(sv, 0, "10.2.0.10/24");
    n.gw(sv, "10.2.0.1");
    n.link(s1, 0, r1, 0);
    n.link(r1, 1, r2, 0);
    n.link(r2, 1, s2, 0);
    n.link(s1, 1, pc1, 0);
    n.link(s1, 2, pc2, 0);
    n.link(s2, 1, sv, 0);
    n
}

fn vlan() -> Network {
    let mut n = Network::new();
    let r1 = n.dev(DeviceType::Router, "R1", 420.0, 80.0);
    let sw = n.dev(DeviceType::Switch, "SW1", 420.0, 260.0);
    let pcs = [("PC-A1", 10, 200.0), ("PC-A2", 10, 340.0), ("PC-B1", 20, 500.0), ("PC-B2", 20, 640.0)];
    {
        let d = n.devices.get_mut(&r1).unwrap();
        let mac = d.ports[0].mac;
        let ip = d.ip.as_mut().unwrap();
        ip.ifaces.push(L3Iface::subif("Gi0/0", 0, 10, mac));
        ip.ifaces.push(L3Iface::subif("Gi0/0", 0, 20, mac));
    }
    let nif = n.ip_mut(r1).unwrap().ifaces.len();
    n.addr(r1, nif - 2, "192.168.10.1/24");
    n.addr(r1, nif - 1, "192.168.20.1/24");
    n.devices.get_mut(&sw).unwrap().switch.as_mut().unwrap().modes[0] =
        PortMode::Trunk { native: 1, allowed: vec![10, 20] };
    n.link(r1, 0, sw, 0);
    for (i, (nm, v, x)) in pcs.iter().enumerate() {
        let pc = n.dev(DeviceType::Pc, nm, *x, 440.0);
        let host = if i % 2 == 0 { 11 } else { 12 };
        n.addr(pc, 0, &format!("192.168.{v}.{host}/24"));
        n.gw(pc, &format!("192.168.{v}.1"));
        n.devices.get_mut(&sw).unwrap().switch.as_mut().unwrap().modes[i + 1] = PortMode::Access { vlan: *v };
        n.link(sw, i + 1, pc, 0);
    }
    n
}

fn l3fw() -> Network {
    let mut n = Network::new();
    let l3 = n.dev(DeviceType::L3Switch, "L3SW", 300.0, 260.0);
    let fw = n.dev(DeviceType::Firewall, "FW1", 560.0, 260.0);
    let sv = n.dev(DeviceType::Server, "DMZ-Web", 780.0, 260.0);
    let pc1 = n.dev(DeviceType::Pc, "営業PC", 160.0, 440.0);
    let pc2 = n.dev(DeviceType::Pc, "開発PC", 440.0, 440.0);
    {
        let d = n.devices.get_mut(&l3).unwrap();
        let mac = d.ifaces_mac();
        let ip = d.ip.as_mut().unwrap();
        ip.ifaces.clear();
        for v in [10u16, 20, 99] {
            ip.ifaces.push(L3Iface::svi(v, mac));
        }
        let sw = d.switch.as_mut().unwrap();
        sw.modes[0] = PortMode::Access { vlan: 99 };
        sw.modes[1] = PortMode::Access { vlan: 10 };
        sw.modes[2] = PortMode::Access { vlan: 20 };
    }
    n.addr(l3, 0, "192.168.10.1/24");
    n.addr(l3, 1, "192.168.20.1/24");
    n.addr(l3, 2, "10.99.0.1/30");
    n.gw(l3, "10.99.0.2");
    n.addr(fw, 0, "10.99.0.2/30");
    n.addr(fw, 1, "172.16.0.1/24");
    {
        let f = n.ip_mut(fw).unwrap();
        f.routes.push(crate::ipnode::StaticRoute { dest: cidr("192.168.0.0/16"), next_hop: ip("10.99.0.1") });
        let any = cidr("0.0.0.0/0");
        f.acls.push(Acl {
            name: "TO-DMZ".into(),
            rules: vec![
                AclRule { action: AclAction::Permit, proto: AclProto::Tcp, src: cidr("192.168.0.0/16"), dst: cidr("172.16.0.10/32"), dst_ports: Some((80, 80)) },
                AclRule { action: AclAction::Permit, proto: AclProto::Icmp, src: cidr("192.168.20.0/24"), dst: any, dst_ports: None },
                AclRule::any(AclAction::Deny),
            ],
        });
        f.acls.push(Acl { name: "FROM-DMZ".into(), rules: vec![AclRule::any(AclAction::Deny)] });
        f.ifaces[1].acl_out = Some("TO-DMZ".into());
        f.ifaces[1].acl_in = Some("FROM-DMZ".into());
        f.stateful_firewall = true;
    }
    n.addr(sv, 0, "172.16.0.10/24");
    n.gw(sv, "172.16.0.1");
    n.addr(pc1, 0, "192.168.10.11/24");
    n.gw(pc1, "192.168.10.1");
    n.addr(pc2, 0, "192.168.20.11/24");
    n.gw(pc2, "192.168.20.1");
    n.link(l3, 0, fw, 0);
    n.link(fw, 1, sv, 0);
    n.link(l3, 1, pc1, 0);
    n.link(l3, 2, pc2, 0);
    n
}

fn hub() -> Network {
    let mut n = Network::new();
    let h = n.dev(DeviceType::Hub, "HUB1", 250.0, 200.0);
    let s = n.dev(DeviceType::Switch, "SW1", 600.0, 200.0);
    for i in 0..3 {
        let pc = n.dev(DeviceType::Pc, &format!("H-PC{}", i + 1), 120.0 + i as f32 * 130.0, 400.0);
        n.addr(pc, 0, &format!("192.168.1.{}/24", 11 + i));
        n.link(h, i, pc, 0);
        let pc = n.dev(DeviceType::Pc, &format!("S-PC{}", i + 1), 470.0 + i as f32 * 130.0, 400.0);
        n.addr(pc, 0, &format!("192.168.2.{}/24", 11 + i));
        n.link(s, i, pc, 0);
    }
    n
}

/// Three switches wired in a triangle: without STP this loop would turn
/// every broadcast into a storm.
fn stp() -> Network {
    let mut n = Network::new();
    let s1 = n.dev(DeviceType::Switch, "SW1", 420.0, 90.0);
    let s2 = n.dev(DeviceType::Switch, "SW2", 220.0, 300.0);
    let s3 = n.dev(DeviceType::Switch, "SW3", 620.0, 300.0);
    for (k, s) in [s1, s2, s3].into_iter().enumerate() {
        let sw = n.devices.get_mut(&s).unwrap().switch.as_mut().unwrap();
        // shortened timers so convergence is quick to watch
        sw.stp.hello = 2;
        sw.stp.max_age = 10;
        sw.stp.fwd_delay = 4;
        // SW1 becomes the root bridge
        sw.stp.priority = if k == 0 { 4096 } else { 32768 };
    }
    n.link(s1, 0, s2, 0);
    n.link(s1, 1, s3, 0);
    n.link(s2, 1, s3, 1);
    let pc1 = n.dev(DeviceType::Pc, "PC1", 120.0, 460.0);
    let pc2 = n.dev(DeviceType::Pc, "PC2", 720.0, 460.0);
    let sv = n.dev(DeviceType::Server, "SV1", 640.0, 60.0);
    n.addr(pc1, 0, "192.168.10.11/24");
    n.addr(pc2, 0, "192.168.10.12/24");
    n.addr(sv, 0, "192.168.10.100/24");
    n.link(s2, 2, pc1, 0);
    n.link(s3, 2, pc2, 0);
    n.link(s1, 2, sv, 0);
    n
}

/// Three switches in a triangle with two VLANs. Rapid-PVST+ runs one
/// tree per VLAN; SW1 is the root for VLAN 10 and SW2 for VLAN 20, so each
/// VLAN blocks a different link (load balancing).
fn pvst() -> Network {
    use crate::stp::StpMode;
    let mut n = Network::new();
    let s1 = n.dev(DeviceType::Switch, "SW1", 420.0, 90.0);
    let s2 = n.dev(DeviceType::Switch, "SW2", 220.0, 300.0);
    let s3 = n.dev(DeviceType::Switch, "SW3", 620.0, 300.0);
    let trunk = || PortMode::Trunk { native: 1, allowed: vec![1, 10, 20] };
    for (k, s) in [s1, s2, s3].into_iter().enumerate() {
        let sw = n.devices.get_mut(&s).unwrap().switch.as_mut().unwrap();
        sw.stp.mode = StpMode::Rstp;
        sw.stp.per_vlan = true;
        sw.stp.hello = 2;
        sw.stp.max_age = 10;
        sw.stp.fwd_delay = 4;
        match k {
            0 => sw.stp.vlan_priority = vec![(1, 4096), (10, 4096)],
            1 => sw.stp.vlan_priority = vec![(20, 4096)],
            _ => {}
        }
        sw.modes[0] = trunk();
        sw.modes[1] = trunk();
        if k > 0 {
            sw.modes[2] = PortMode::Access { vlan: 10 };
            sw.modes[3] = PortMode::Access { vlan: 20 };
        }
    }
    n.link(s1, 0, s2, 0);
    n.link(s1, 1, s3, 0);
    n.link(s2, 1, s3, 1);
    let hosts = [
        ("PC-A10", s2, 2, "192.168.10.11/24", 100.0, 470.0),
        ("PC-B20", s2, 3, "192.168.20.11/24", 260.0, 470.0),
        ("PC-C10", s3, 2, "192.168.10.12/24", 580.0, 470.0),
        ("PC-D20", s3, 3, "192.168.20.12/24", 740.0, 470.0),
    ];
    for (name, sw, port, addr, x, y) in hosts {
        let pc = n.dev(DeviceType::Pc, name, x, y);
        n.addr(pc, 0, addr);
        n.link(sw, port, pc, 0);
    }
    n
}

/// The PVST+ triangle running MSTP instead: VLANs 10/11 map to MSTI 1
/// (root SW1) and VLANs 20/21 to MSTI 2 (root SW2), all in region "CAMPUS".
fn mstp() -> Network {
    use crate::stp::{MstConfig, MstInstanceConfig, StpMode};
    let mut n = pvst();
    let names = ["SW1", "SW2", "SW3"];
    for (k, name) in names.iter().enumerate() {
        let id = n.device_by_name(name).unwrap();
        let sw = n.devices.get_mut(&id).unwrap().switch.as_mut().unwrap();
        sw.stp.mode = StpMode::Mstp;
        sw.stp.per_vlan = false;
        sw.stp.vlan_priority.clear();
        sw.stp.priority = if k == 0 { 4096 } else { 32768 };
        sw.stp.mst = MstConfig {
            region: "CAMPUS".into(),
            revision: 1,
            instances: vec![
                MstInstanceConfig { id: 1, vlans: vec![10, 11], priority: if k == 0 { 4096 } else { 32768 } },
                MstInstanceConfig { id: 2, vlans: vec![20, 21], priority: if k == 1 { 4096 } else { 32768 } },
            ],
        };
        for p in 0..2 {
            sw.modes[p] = PortMode::Trunk { native: 1, allowed: vec![1, 10, 11, 20, 21] };
        }
    }
    n
}

/// Four routers in a ring running OSPF, with a LAN on R1 and on R3.
fn ospf() -> Network {
    let mut n = Network::new();
    let r1 = n.dev(DeviceType::Router, "R1", 250.0, 120.0);
    let r2 = n.dev(DeviceType::Router, "R2", 560.0, 120.0);
    let r3 = n.dev(DeviceType::Router, "R3", 560.0, 360.0);
    let r4 = n.dev(DeviceType::Router, "R4", 250.0, 360.0);
    // Gi0/0 LAN, Gi0/1 clockwise link, Gi0/2 counter-clockwise link
    n.addr(r1, 1, "10.0.12.1/30");
    n.addr(r2, 2, "10.0.12.2/30");
    n.addr(r2, 1, "10.0.23.1/30");
    n.addr(r3, 2, "10.0.23.2/30");
    n.addr(r3, 1, "10.0.34.1/30");
    n.addr(r4, 2, "10.0.34.2/30");
    n.addr(r4, 1, "10.0.41.1/30");
    n.addr(r1, 2, "10.0.41.2/30");
    n.addr(r1, 0, "192.168.1.1/24");
    n.addr(r3, 0, "192.168.3.1/24");
    for (k, r) in [r1, r2, r3, r4].into_iter().enumerate() {
        let node = n.ip_mut(r).unwrap();
        node.ospf.enabled = true;
        node.ospf.router_id = Some(Ipv4Addr::new(k as u8 + 1, k as u8 + 1, k as u8 + 1, k as u8 + 1));
        node.ospf.hello = 5;
        node.ospf.dead = 20;
        for i in node.ifaces.iter_mut() {
            i.ospf = i.addr.is_some();
            // router-to-router /30 links: no DR election
            i.ospf_p2p = i.addr.map(|a| a.prefix == 30).unwrap_or(false);
        }
    }
    let s1 = n.dev(DeviceType::Switch, "SW1", 60.0, 120.0);
    let s3 = n.dev(DeviceType::Switch, "SW3", 760.0, 360.0);
    let pc1 = n.dev(DeviceType::Pc, "PC1", 60.0, 280.0);
    let pc3 = n.dev(DeviceType::Pc, "PC3", 760.0, 520.0);
    n.addr(pc1, 0, "192.168.1.11/24");
    n.gw(pc1, "192.168.1.1");
    n.addr(pc3, 0, "192.168.3.11/24");
    n.gw(pc3, "192.168.3.1");
    n.link(r1, 0, s1, 0);
    n.link(s1, 1, pc1, 0);
    n.link(r3, 0, s3, 0);
    n.link(s3, 1, pc3, 0);
    n.link(r1, 1, r2, 2);
    n.link(r2, 1, r3, 2);
    n.link(r3, 1, r4, 2);
    n.link(r4, 1, r1, 2);
    n
}

/// RIPv2 on the same ring as the OSPF preset (timers shortened for the demo).
fn rip() -> Network {
    let mut n = ospf();
    for d in n.devices.values_mut() {
        if let Some(node) = d.ip.as_mut() {
            if node.ospf.enabled {
                node.ospf = Default::default();
                node.rip.enabled = true;
                node.rip.update = 10;
                node.rip.invalid = 60;
                node.rip.flush = 80;
                for i in node.ifaces.iter_mut() {
                    i.rip = i.ospf;
                    i.ospf = false;
                    i.ospf_p2p = false;
                }
            }
        }
    }
    n
}

/// BGP: AS65001 (R1, R2 with iBGP), AS65002 (R3) and AS65003 (R4).
/// R1 reaches AS65002 directly and through AS65003.
fn bgp() -> Network {
    use crate::bgp::BgpNeighbor;
    let mut n = Network::new();
    let r1 = n.dev(DeviceType::Router, "R1", 300.0, 200.0);
    let r2 = n.dev(DeviceType::Router, "R2", 80.0, 200.0);
    let r3 = n.dev(DeviceType::Router, "R3", 560.0, 80.0);
    let r4 = n.dev(DeviceType::Router, "R4", 560.0, 340.0);
    let pc2 = n.dev(DeviceType::Pc, "PC2", 80.0, 380.0);
    let pc3 = n.dev(DeviceType::Pc, "PC3", 780.0, 80.0);
    let pc4 = n.dev(DeviceType::Pc, "PC4", 780.0, 340.0);
    n.addr(r1, 0, "10.0.12.1/30");
    n.addr(r2, 0, "10.0.12.2/30");
    n.addr(r1, 1, "10.0.13.1/30");
    n.addr(r3, 0, "10.0.13.2/30");
    n.addr(r1, 2, "10.0.14.1/30");
    n.addr(r4, 0, "10.0.14.2/30");
    n.addr(r3, 1, "10.0.34.1/30");
    n.addr(r4, 1, "10.0.34.2/30");
    n.addr(r2, 1, "192.168.2.1/24");
    n.addr(r3, 2, "192.168.3.1/24");
    n.addr(r4, 2, "192.168.4.1/24");
    for (pc, a, gw) in [(pc2, "192.168.2.11/24", "192.168.2.1"), (pc3, "192.168.3.11/24", "192.168.3.1"), (pc4, "192.168.4.11/24", "192.168.4.1")] {
        n.addr(pc, 0, a);
        n.gw(pc, gw);
    }
    let cfg = |asn: u32, id: &str, nets: &[&str], nbrs: Vec<BgpNeighbor>| crate::bgp::BgpConfig {
        enabled: true,
        asn,
        router_id: Some(ip(id)),
        neighbors: nbrs,
        networks: nets.iter().map(|c| cidr(c)).collect(),
        hold: 30,
        connect_retry: 5,
        ..Default::default()
    };
    let mut to_r2 = BgpNeighbor::new(ip("10.0.12.2"), 65001);
    to_r2.next_hop_self = true;
    n.ip_mut(r1).unwrap().bgp = cfg(65001, "1.1.1.1", &[], vec![to_r2, BgpNeighbor::new(ip("10.0.13.2"), 65002), BgpNeighbor::new(ip("10.0.14.2"), 65003)]);
    n.ip_mut(r2).unwrap().bgp = cfg(65001, "2.2.2.2", &["192.168.2.0/24"], vec![BgpNeighbor::new(ip("10.0.12.1"), 65001)]);
    n.ip_mut(r3).unwrap().bgp = cfg(65002, "3.3.3.3", &["192.168.3.0/24"], vec![BgpNeighbor::new(ip("10.0.13.1"), 65001), BgpNeighbor::new(ip("10.0.34.2"), 65003)]);
    n.ip_mut(r4).unwrap().bgp = cfg(65003, "4.4.4.4", &["192.168.4.0/24"], vec![BgpNeighbor::new(ip("10.0.14.1"), 65001), BgpNeighbor::new(ip("10.0.34.1"), 65002)]);
    n.link(r1, 0, r2, 0);
    n.link(r1, 1, r3, 0);
    n.link(r1, 2, r4, 0);
    n.link(r3, 1, r4, 1);
    n.link(r2, 1, pc2, 0);
    n.link(r3, 2, pc3, 0);
    n.link(r4, 2, pc4, 0);
    n
}

/// Area 2 hangs off R4, which only touches area 1: a virtual link between
/// the ABRs R1 and R4 through area 1 joins it to the backbone.
fn ospf_vlink() -> Network {
    use crate::ospf::VirtualLink;
    let mut n = ospf_area();
    let r1 = n.device_by_name("R1").unwrap();
    let r4 = n.device_by_name("R4").unwrap();
    let r6 = n.dev(DeviceType::Router, "R6", 40.0, 520.0);
    let pc6 = n.dev(DeviceType::Pc, "PC6", 200.0, 520.0);
    n.addr(r4, 2, "10.0.46.1/30");
    n.addr(r6, 0, "10.0.46.2/30");
    n.addr(r6, 1, "192.168.6.1/24");
    n.addr(pc6, 0, "192.168.6.11/24");
    n.gw(pc6, "192.168.6.1");
    n.link(r4, 2, r6, 0);
    n.link(r6, 1, pc6, 0);
    {
        let x = n.ip_mut(r6).unwrap();
        x.ospf.enabled = true;
        x.ospf.router_id = Some(ip("6.6.6.6"));
        x.ospf.hello = 5;
        x.ospf.dead = 20;
        for i in x.ifaces.iter_mut().filter(|i| i.addr.is_some()) {
            i.ospf = true;
            i.ospf_area = 2;
            i.ospf_p2p = i.addr.unwrap().prefix == 30;
        }
    }
    {
        let y = n.ip_mut(r4).unwrap();
        y.ifaces[2].ospf = true;
        y.ifaces[2].ospf_area = 2;
        y.ifaces[2].ospf_p2p = true;
        y.ospf.virtual_links.push(VirtualLink { transit_area: 1, peer: ip("1.1.1.1") });
    }
    n.ip_mut(r1).unwrap().ospf.virtual_links.push(VirtualLink { transit_area: 1, peer: ip("4.4.4.4") });
    n
}

/// Multi-area OSPF: a broadcast backbone segment with DR/BDR election,
/// area 1 behind the ABR R1, and R2 as ASBR towards the Internet.
fn ospf_area() -> Network {
    let mut n = Network::new();
    let sw0 = n.dev(DeviceType::Switch, "SW0", 370.0, 200.0);
    let r1 = n.dev(DeviceType::Router, "R1", 200.0, 200.0);
    let r2 = n.dev(DeviceType::Router, "R2", 520.0, 60.0);
    let r3 = n.dev(DeviceType::Router, "R3", 620.0, 200.0);
    let r5 = n.dev(DeviceType::Router, "R5", 370.0, 360.0);
    let r4 = n.dev(DeviceType::Router, "R4", 40.0, 200.0);
    let net = n.dev(DeviceType::Internet, "Internet", 720.0, 60.0);
    let pc1 = n.dev(DeviceType::Pc, "PC1", 200.0, 360.0);
    let pc3 = n.dev(DeviceType::Pc, "PC3", 780.0, 200.0);
    let pc4 = n.dev(DeviceType::Pc, "PC4", 40.0, 360.0);
    let pc5 = n.dev(DeviceType::Pc, "PC5", 540.0, 360.0);
    // backbone segment 10.0.0.0/24 (broadcast: DR/BDR)
    n.addr(r1, 0, "10.0.0.1/24");
    n.addr(r2, 0, "10.0.0.2/24");
    n.addr(r3, 0, "10.0.0.3/24");
    n.addr(r5, 0, "10.0.0.5/24");
    // R2-R3 point-to-point backup link
    n.addr(r2, 1, "10.0.23.1/30");
    n.addr(r3, 1, "10.0.23.2/30");
    // LANs
    n.addr(r1, 1, "192.168.1.1/24");
    n.addr(r3, 2, "192.168.3.1/24");
    n.addr(r5, 1, "192.168.5.1/24");
    // area 1: R1-R4 and R4's LAN
    n.addr(r1, 2, "10.0.14.1/30");
    n.addr(r4, 0, "10.0.14.2/30");
    n.addr(r4, 1, "192.168.4.1/24");
    // R2 uplink to the Internet (not in OSPF)
    n.addr(r2, 2, "203.0.113.2/24");
    n.addr(net, 0, "203.0.113.254/24");
    n.gw(r2, "203.0.113.254");
    for (k, r) in [r1, r2, r3, r4, r5].into_iter().enumerate() {
        let id = [1u8, 2, 3, 4, 5][k];
        let node = n.ip_mut(r).unwrap();
        node.ospf.enabled = true;
        node.ospf.router_id = Some(Ipv4Addr::new(id, id, id, id));
        node.ospf.hello = 5;
        node.ospf.dead = 20;
        for i in node.ifaces.iter_mut() {
            let Some(a) = i.addr else { continue };
            if a.addr.octets()[0] == 203 {
                continue;
            }
            i.ospf = true;
            i.ospf_p2p = a.prefix == 30;
            i.ospf_area = u32::from(a.addr == ip("10.0.14.1") || a.addr == ip("10.0.14.2") || a.addr == ip("192.168.4.1"));
        }
    }
    // R5 never becomes DR/BDR
    n.ip_mut(r5).unwrap().ifaces[0].ospf_priority = 0;
    {
        // ASBR: default route and a redistributed static route
        let r = n.ip_mut(r2).unwrap();
        r.ospf.default_originate = true;
        r.ospf.redistribute_static = true;
        r.routes.push(StaticRoute { dest: cidr("198.51.100.0/24"), next_hop: ip("203.0.113.254") });
        let i = n.ip_mut(net).unwrap();
        i.routes.push(StaticRoute { dest: cidr("10.0.0.0/8"), next_hop: ip("203.0.113.2") });
        i.routes.push(StaticRoute { dest: cidr("192.168.0.0/16"), next_hop: ip("203.0.113.2") });
    }
    for (pc, a, g) in [
        (pc1, "192.168.1.11/24", "192.168.1.1"),
        (pc3, "192.168.3.11/24", "192.168.3.1"),
        (pc4, "192.168.4.11/24", "192.168.4.1"),
        (pc5, "192.168.5.11/24", "192.168.5.1"),
    ] {
        n.addr(pc, 0, a);
        n.gw(pc, g);
    }
    n.link(r1, 0, sw0, 0);
    n.link(r2, 0, sw0, 1);
    n.link(r3, 0, sw0, 2);
    n.link(r5, 0, sw0, 3);
    n.link(r2, 1, r3, 1);
    n.link(r2, 2, net, 0);
    n.link(r1, 1, pc1, 0);
    n.link(r3, 2, pc3, 0);
    n.link(r5, 1, pc5, 0);
    n.link(r1, 2, r4, 0);
    n.link(r4, 1, pc4, 0);
    n
}

impl crate::device::Device {
    fn ifaces_mac(&self) -> crate::addr::MacAddr {
        crate::addr::MacAddr::generate(self.id, 0)
    }
}
