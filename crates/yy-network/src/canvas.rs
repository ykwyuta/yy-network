use crate::labels::{Block, Labels};
use crate::app::{Selection, Tool, YyApp};
use crate::lock;
use crate::util;
use eframe::egui::{self, pos2, vec2, Align2, Color32, FontId, Pos2, Rect, Sense, Shape, Stroke, StrokeKind};
use netsim_core::device::{Device, DeviceId, DeviceType, PortKind};
use netsim_core::network::TraceStatus;
use netsim_core::ospf::NbrState;
use netsim_core::stp::PortState;
use std::collections::HashSet;

const R: f32 = 26.0;

/// World (device positions) ⇄ screen. With `rot` the drawing is shown
/// transposed (x ⇄ y): a wide network reads top-to-bottom on a phone held
/// upright. Only the view turns; saved positions stay as they are.
#[derive(Clone, Copy)]
struct View {
    origin: egui::Vec2,
    pan: egui::Vec2,
    zoom: f32,
    rot: bool,
}

impl View {
    fn turn(&self, v: egui::Vec2) -> egui::Vec2 {
        if self.rot { vec2(v.y, v.x) } else { v }
    }
    fn w2s(&self, p: [f32; 2]) -> Pos2 {
        (self.turn(vec2(p[0], p[1])) * self.zoom + self.pan + self.origin).to_pos2()
    }
    fn s2w(&self, p: Pos2) -> [f32; 2] {
        let w = self.turn((p - self.origin - self.pan).to_vec2() / self.zoom);
        [w.x, w.y]
    }
}

fn wider_than_tall(net: &netsim_core::Network) -> bool {
    let (mut min, mut max) = ([f32::MAX; 2], [f32::MIN; 2]);
    for d in net.devices.values() {
        for k in 0..2 {
            min[k] = min[k].min(d.pos[k]);
            max[k] = max[k].max(d.pos[k]);
        }
    }
    max[0] - min[0] > (max[1] - min[1]) * 1.2
}

/// Zoom and pan so that every device is visible in `rect` (never zooming in
/// beyond 100 %).
fn fit_view(app: &mut YyApp, rect: Rect) {
    let s = lock(&app.shared);
    let rot = app.rotate_view;
    let walls = s.net.walls.iter().flat_map(|w| [w.a, w.b]);
    let mut it = s.net.devices.values().map(|d| d.pos).chain(walls).map(|p| if rot { pos2(p[1], p[0]) } else { pos2(p[0], p[1]) });
    let Some(first) = it.next() else {
        app.zoom = 1.0;
        app.pan = vec2(0.0, 0.0);
        return;
    };
    let mut bb = Rect::from_min_max(first, first);
    for p in it {
        bb.extend_with(p);
    }
    // room for the icon, the name and the address labels
    let bb = Rect::from_min_max(bb.min - vec2(R + 50.0, R + 30.0), bb.max + vec2(R + 50.0, R + 85.0));
    let zoom = (rect.width() / bb.width()).min(rect.height() / bb.height()).clamp(0.3, 1.0);
    app.zoom = zoom;
    // world centre of the box at the centre of the canvas
    app.pan = rect.size() / 2.0 - bb.center().to_vec2() * zoom;
}

#[derive(Clone, Copy)]
pub struct CanvasDrag {
    origin: Pos2,
    pan: egui::Vec2,
    zoom: f32,
    device: Option<(DeviceId, [f32; 2])>,
    moved: bool,
}

pub fn show(app: &mut YyApp, ui: &mut egui::Ui) {
    let rect = ui.max_rect();
    if app.fit_request && rect.width() > 50.0 && rect.height() > 50.0 {
        app.fit_request = false;
        // after loading or turning the phone: upright shows a wide
        // network turned, landscape shows it as drawn
        if std::mem::take(&mut app.auto_rotate) && app.compact {
            app.rotate_view = app.portrait && wider_than_tall(&lock(&app.shared).net);
        }
        fit_view(app, rect);
    }
    // compact layout: the panel that opened may cover the device just tapped
    if let Some(d) = app.ensure_visible.take() {
        let pos = lock(&app.shared).net.devices.get(&d).map(|x| x.pos);
        if let Some(pos) = pos {
            let sp = View { origin: rect.min.to_vec2(), pan: app.pan, zoom: app.zoom, rot: app.rotate_view }.w2s(pos);
            // shift just enough to bring it inside the visible area
            let inner = rect.shrink(60.0);
            let target = pos2(sp.x.clamp(inner.left(), inner.right()), sp.y.clamp(inner.top(), inner.bottom()));
            app.pan += target - sp;
        }
    }
    let resp = ui.interact(rect, ui.scope_id().with("canvas"), Sense::click_and_drag());
    let ts = if app.touch_style { 1.25 } else { 1.0 };
    let painter = ui.painter_at(rect);
    painter.rect_filled(rect, 0.0, Color32::from_rgb(248, 249, 252));

    let origin = rect.min.to_vec2();
    let rot = app.rotate_view;
    let to_world = {
        let view = View { origin, pan: app.pan, zoom: app.zoom, rot };
        move |p: Pos2| view.s2w(p)
    };

    // zoom with wheel
    if resp.hovered() {
        let scroll = ui.input(|i| i.smooth_scroll_delta.y);
        let zd = ui.input(|i| i.zoom_delta());
        let factor = zd * (1.0 + scroll * 0.0015);
        if (factor - 1.0).abs() > 1e-4 {
            if let Some(mp) = ui.input(|i| i.pointer.hover_pos().or(i.pointer.interact_pos())) {
                let before = to_world(mp);
                app.zoom = (app.zoom * factor).clamp(0.3, 3.0);
                let view = View { origin, pan: app.pan, zoom: app.zoom, rot };
                app.pan = mp.to_vec2() - origin - view.turn(vec2(before[0], before[1])) * app.zoom;
            }
        }
    }

    let (zoom, pan) = (app.zoom, app.pan);
    let view = View { origin, pan, zoom, rot };
    let to_screen = move |p: [f32; 2]| view.w2s(p);
    let clicked_world = |p: Pos2| view.s2w(p);
    let shared = app.shared.clone();
    let mut s = lock(&shared);
    let running = s.running;
    let net = &mut s.net;
    let now = net.rt.now;
    // A lifted finger sends the release and "pointer gone" together, which
    // leaves no hover position: a tap is where the finger was released.
    let pointer = ui
        .input(|i| {
            let released = i.events.iter().rev().find_map(|e| match e {
                egui::Event::PointerButton { pos, button: egui::PointerButton::Primary, pressed: false, .. } => Some(*pos),
                _ => None,
            });
            i.pointer.hover_pos().or(released)
        })
        .filter(|p| rect.contains(*p));
    // fingers are less exact than a mouse: also accept taps just beside things
    let (device_slop, link_reach, packet_reach) = if app.touch_style { (12.0, 12.0, 14.0) } else { (4.0, 6.0, 9.0) };

    // highlight path of the selected trace
    let mut path_links = HashSet::new();
    if let Some(t) = app.selected_trace {
        for id in net.trace_path(t) {
            if let Some(r) = net.trace_get(id) {
                path_links.insert(r.link);
            }
        }
    }

    // ---------------- hit testing ----------------
    let touch = app.touch_style;
    let hit_device = |p: Pos2, devs: &std::collections::BTreeMap<DeviceId, Device>| -> Option<DeviceId> {
        let distance = |d: &Device| to_screen(d.pos).distance(p);
        let near = || devs.values().rev().filter(|d| distance(d) < R * zoom + device_slop);
        // on top first; with only the margins hit, the closest
        near()
            .find(|d| distance(d) < R * zoom + 4.0)
            .or_else(|| near().min_by(|a, b| distance(a).total_cmp(&distance(b))))
            .map(|d| d.id)
    };
    let hovered_dev = pointer.and_then(|p| hit_device(p, &net.devices));
    let hovered_link = if hovered_dev.is_none() {
        pointer.and_then(|p| {
            net.links.values().find_map(|l| {
                let a = to_screen(net.devices.get(&l.a.0)?.pos);
                let b = to_screen(net.devices.get(&l.b.0)?.pos);
                (dist_to_segment(p, a, b) < link_reach).then_some(l.id)
            })
        })
    } else {
        None
    };

    // packets (computed before drawing so they can be clicked)
    const MAX_PACKET_MARKERS: usize = 512;
    let mut packets = Vec::new();
    for t in net.in_flight() {
        if packets.len() >= MAX_PACKET_MARKERS && app.selected_trace != Some(t.id) {
            continue;
        }
        let (Some(a), Some(b)) = (net.devices.get(&t.from.0), net.devices.get(&t.to.0)) else { continue };
        if a.id == b.id {
            continue; // a beacon, for everybody
        }
        let span = (t.t_end.saturating_sub(t.t_start)).max(1) as f32;
        let frac = (now.saturating_sub(t.t_start) as f32 / span).clamp(0.0, 1.0);
        let pa = to_screen(a.pos);
        let pb = to_screen(b.pos);
        let dir = (pb - pa).normalized();
        let start = pa + dir * R * zoom;
        let end = pb - dir * R * zoom;
        let p = start + (end - start) * frac;
        if rect.expand(24.0).contains(p) {
            packets.push((t.id, p, t.frame.class()));
        }
    }
    let hovered_packet = pointer.and_then(|p| packets.iter().find(|(_, pp, _)| pp.distance(p) < packet_reach).map(|x| x.0));

    // ---------------- interaction ----------------
    let (press, release, cursor, down) = ui.input(|input| {
        let (mut press, mut release) = (None, None);
        for event in &input.events {
            if let egui::Event::PointerButton { pos, button: egui::PointerButton::Primary, pressed, .. } = event {
                if *pressed {
                    press = Some(*pos);
                    release = None;
                } else {
                    release = Some(*pos);
                }
            }
        }
        (press, release, input.pointer.interact_pos(), input.pointer.primary_down())
    });
    if let Some(origin) = press {
        app.canvas_drag = (rect.contains(origin) && ui.ctx().layer_id_at(origin) == Some(resp.layer_id)).then(|| {
            // touch: only the selected device follows the finger, a drag
            // elsewhere pans (no devices moved by accident while scrolling)
            let device = if app.tool == Tool::Select {
                hit_device(origin, &net.devices)
                    .filter(|id| !touch || app.selected == Selection::Device(*id))
                    .and_then(|id| net.devices.get(&id).map(|d| (id, d.pos)))
            } else {
                None
            };
            CanvasDrag { origin, pan, zoom, device, moved: false }
        });
    }
    if app.tool == Tool::Wall && ui.input(|i| i.multi_touch().is_some()) {
        app.canvas_drag = None; // zooming, not drawing
    }
    let mut dragged = false;
    if let (Some(drag), Some(at)) = (&mut app.canvas_drag, release.or(cursor)) {
        // Preserve the grab point, including a complete drag delivered in
        // a single frame, where egui may never report a dragged widget.
        let delta = at - drag.origin;
        if (down || release.is_some()) && (drag.moved || delta.length_sq() > 36.0) {
            dragged = true;
            drag.moved = true;
            if let Some((id, start)) = drag.device {
                if let Some(dev) = net.devices.get_mut(&id) {
                    let d = view.turn(delta) / drag.zoom;
                    dev.pos = [start[0] + d.x, start[1] + d.y];
                    app.selected = Selection::Device(id);
                }
            } else if app.tool == Tool::Wall {
                if release.is_some() {
                    // on the grid, and straight if it nearly is
                    let snap = |p: Pos2| clicked_world(p).map(|v| (v / 10.0).round() * 10.0);
                    let (a, mut b) = (snap(drag.origin), snap(at));
                    for k in 0..2 {
                        if (a[k] - b[k]).abs() <= 10.0 && (a[1 - k] - b[1 - k]).abs() > 30.0 {
                            b[k] = a[k];
                        }
                    }
                    if a != b {
                        net.walls.push(netsim_core::wifi::Wall { a, b, material: app.wall });
                    }
                }
            } else {
                app.pan = drag.pan + delta;
            }
        }
    }
    if !down {
        app.canvas_drag = None;
    }
    // the release of a long press is not a tap
    if !dragged && resp.clicked() && app.device_menu.is_none() {
        match app.tool {
            Tool::Place(t) => {
                if let Some(p) = pointer {
                    let id = net.add_device(t, clicked_world(p));
                    app.selected = Selection::Device(id);
                    if app.compact {
                        app.ensure_visible = Some(id);
                    }
                    app.status = format!("{} を追加しました。右のパネルで設定できます。", net.devices[&id].name);
                    app.edits.clear();
                }
                app.tool = Tool::Select;
            }
            Tool::Connect => {
                if let Some(d) = hovered_dev {
                    match app.connect_from {
                        None => app.connect_from = Some(d),
                        Some(a) if a == d => app.connect_from = None,
                        Some(a) => {
                            match net.auto_connect(a, d) {
                                Ok(l) => {
                                    let link = &net.links[&l];
                                    app.status = format!(
                                        "接続: {} {} ⇄ {} {}",
                                        net.devices[&link.a.0].name,
                                        net.devices[&link.a.0].ports[link.a.1].name,
                                        net.devices[&link.b.0].name,
                                        net.devices[&link.b.0].ports[link.b.1].name
                                    );
                                }
                                Err(e) => app.status = e,
                            }
                            app.connect_from = None;
                            app.edits.clear();
                        }
                    }
                } else {
                    app.connect_from = None;
                }
            }
            Tool::Delete => {
                if let Some(d) = hovered_dev {
                    net.remove_device(d);
                    app.selected = Selection::None;
                } else if let Some(l) = hovered_link {
                    net.remove_link(l);
                    app.selected = Selection::None;
                } else if let Some(p) = pointer {
                    let near = |w: &netsim_core::wifi::Wall| dist_to_segment(p, to_screen(w.a), to_screen(w.b));
                    let hit = (0..net.walls.len()).min_by(|a, b| near(&net.walls[*a]).total_cmp(&near(&net.walls[*b]))).filter(|i| near(&net.walls[*i]) < if touch { 20.0 } else { 8.0 });
                    if let Some(i) = hit {
                        net.walls.remove(i);
                    }
                }
                app.edits.clear();
            }
            Tool::Wall => {}
            Tool::Select => {
                if let Some(pk) = hovered_packet {
                    app.selected_trace = Some(pk);
                    app.bottom_tab = crate::app::BottomTab::Packets;
                    app.compact_trace = true;
                } else if let Some(d) = hovered_dev {
                    if app.selected != Selection::Device(d) {
                        app.edits.clear();
                        if app.compact {
                            app.ensure_visible = Some(d);
                        }
                    }
                    app.selected = Selection::Device(d);
                } else if let Some(l) = hovered_link {
                    app.selected = Selection::Link(l);
                    app.edits.clear();
                } else {
                    app.selected = Selection::None;
                }
            }
        }
    }
    if resp.long_touched() && app.tool == Tool::Select && !dragged {
        // long press: the device's menu (touch has no right click)
        if let Some((p, d)) = pointer.and_then(|p| hit_device(p, &net.devices).map(|d| (p, d))) {
            app.device_menu = Some((d, p));
        }
    } else if resp.secondary_clicked() {
        app.tool = Tool::Select;
        app.connect_from = None;
    }

    // Use the updated transform for this frame after a pan or drag.
    let (zoom, pan) = (app.zoom, app.pan);
    let view = View { origin, pan, zoom, rot };
    let to_screen = move |p: [f32; 2]| view.w2s(p);
    // grid
    let step = (40.0 * zoom).max(22.0);
    if step > 8.0 {
        let off = vec2(pan.x.rem_euclid(step), pan.y.rem_euclid(step));
        let mut x = rect.left() + off.x;
        while x < rect.right() {
            let mut y = rect.top() + off.y;
            while y < rect.bottom() {
                painter.circle_filled(pos2(x, y), 1.0, Color32::from_gray(215));
                y += step;
            }
            x += step;
        }
    }

    // ---------------- drawing ----------------
    let visible = rect.expand(80.0);
    let bands = draw_wireless(&painter, net, app.selected, &path_links, &to_screen, zoom);
    // text is placed when everything else is known: (places, text, colour, important)
    let mut cable_texts: Vec<(Vec<Pos2>, String, Color32, bool)> = vec![];
    for l in net.links.values() {
        let (Some(da), Some(db)) = (net.devices.get(&l.a.0), net.devices.get(&l.b.0)) else { continue };
        let a = to_screen(da.pos);
        let b = to_screen(db.pos);
        if !visible.intersects(Rect::from_two_pos(a, b)) {
            continue;
        }
        let selected = app.selected == Selection::Link(l.id);
        let on_path = path_links.contains(&l.id);
        let color = if !l.up {
            Color32::from_rgb(220, 80, 80)
        } else if on_path {
            Color32::from_rgb(255, 150, 30)
        } else if selected || hovered_link == Some(l.id) {
            Color32::from_rgb(40, 110, 220)
        } else {
            Color32::from_gray(140)
        };
        let width = if selected || on_path { 3.5 } else { 2.0 };
        if l.up {
            painter.line_segment([a, b], Stroke::new(width, color));
        } else {
            painter.extend(Shape::dashed_line(&[a, b], Stroke::new(width, color), 8.0, 6.0));
        }
        let chosen = selected || hovered_link == Some(l.id);
        // along the cable, on either side, up to its middle
        let beside = |end: Pos2, dir: egui::Vec2, side: f32| -> Vec<Pos2> {
            let n = vec2(-dir.y, dir.x);
            let half = a.distance(b) / 2.0;
            (0..8).map(|k| R * zoom + 18.0 + 15.0 * k as f32).take_while(|t| *t < half)
                .flat_map(|t| [side, -side].map(|s| end + dir * t + n * vec2(16.0, 9.0).dot(n.abs()) * s)).collect()
        };
        // port labels
        if app.show_labels && zoom > 0.6 / ts {
            let dir = (b - a).normalized();
            let pc = Color32::from_gray(90);
            cable_texts.push((beside(a, dir, 1.0), da.ports[l.a.1].name.clone(), pc, chosen));
            cable_texts.push((beside(b, -dir, -1.0), db.ports[l.b.1].name.clone(), pc, chosen));
        }
        // port state dots (STP state on switches)
        let dir = (b - a).normalized();
        let n = vec2(-dir.y, dir.x) * 10.0;
        for (pt, out, dev, port, end, side) in [(a + dir * R * zoom, dir, da, l.a.1, a, -1.0), (b - dir * R * zoom, -dir, db, l.b.1, b, 1.0)] {
            let up = dev.ports[port].enabled && l.up;
            let mut col = if up { Color32::from_rgb(40, 180, 80) } else { Color32::from_rgb(220, 60, 60) };
            let mut role = "";
            if let (true, Some(sw)) = (up && matches!(dev.ports[port].kind, PortKind::Cable | PortKind::Virtual), dev.switch.as_ref().filter(|s| s.stp.enabled)) {
                if let Some(sp) = sw.stp_instance(app.stp_vlan).and_then(|i| i.ports.get(port)) {
                    col = match sp.state {
                        PortState::Forwarding => Color32::from_rgb(40, 180, 80),
                        PortState::Learning | PortState::Listening => Color32::from_rgb(240, 170, 30),
                        PortState::Blocking | PortState::Discarding => Color32::from_rgb(230, 110, 20),
                        PortState::Disabled => Color32::from_rgb(220, 60, 60),
                    };
                    if !sp.edge {
                        role = sp.role.short();
                    }
                    if matches!(sp.state, PortState::Blocking | PortState::Discarding) {
                        // a "blocked" bar across the cable
                        let c = pt + out * 16.0;
                        painter.line_segment([c - n, c + n], Stroke::new(3.0, col));
                    }
                }
            }
            painter.circle_filled(pt, 3.5, col);
            if !role.is_empty() && zoom > 0.6 / ts {
                cable_texts.push((beside(end, out, side), role.into(), col, chosen));
            }
        }
    }

    // the wall that is being drawn
    if let (Tool::Wall, Some(drag), Some(p)) = (app.tool, app.canvas_drag.as_ref().filter(|d| d.moved), cursor) {
        painter.line_segment([drag.origin, p], Stroke::new(5.0 * zoom.max(0.5), wall_color(app.wall).gamma_multiply(0.6)));
    }
    // connect rubber band
    if let (Tool::Connect, Some(a), Some(p)) = (app.tool, app.connect_from, pointer) {
        if let Some(d) = net.devices.get(&a) {
            painter.line_segment([to_screen(d.pos), p], Stroke::new(2.0, Color32::from_rgb(40, 110, 220)));
        }
    }

    for d in net.devices.values() {
        let c = to_screen(d.pos);
        if !visible.contains(c) {
            continue;
        }
        let sel = app.selected == Selection::Device(d.id) || app.connect_from == Some(d.id);
        let hov = hovered_dev == Some(d.id);
        draw_device(&painter, c, R * zoom, d.dtype, sel, hov);
    }

    // packets on top
    for (id, p, class) in &packets {
        let col = util::proto_color(*class);
        let sel = app.selected_trace == Some(*id);
        let r = if sel { 8.5 } else { 6.5 };
        painter.circle_filled(*p, r, col);
        painter.circle_stroke(*p, r, Stroke::new(if sel { 2.5 } else { 1.2 }, if sel { Color32::BLACK } else { Color32::WHITE }));
    }

    // tooltip
    if let Some(pk) = hovered_packet {
        if let Some(t) = net.trace_get(pk) {
            let txt = t.frame.summary();
            resp.clone().on_hover_ui_at_pointer(|ui| {
                ui.label(egui::RichText::new(txt).monospace());
                ui.label(egui::RichText::new("クリックで詳細").small().weak());
            });
        }
    } else if let Some(d) = hovered_dev {
        let dev = &net.devices[&d];
        let mut txt = format!("{} ({})  ポート {}", dev.name, dev.dtype.label(), dev.ports.len());
        for i in dev.ip.iter().flat_map(|ip| &ip.ifaces) {
            if let Some(a) = i.addr {
                txt += &format!("\n{}  {a}", i.name);
            }
        }
        resp.clone().on_hover_text_at_pointer(txt);
    } else if let Some(l) = hovered_link.and_then(|l| net.links.get(&l)) {
        let end = |(d, p): (DeviceId, usize)| net.devices.get(&d).map_or(String::new(), |d| format!("{} {}", d.name, d.ports[p].name));
        resp.clone().on_hover_text_at_pointer(format!("{} ⇄ {}", end(l.a), end(l.b)));
    }

    // dropped frames recently: small red X at the receiving end
    let recent: Vec<_> = net
        .rt
        .trace
        .iter()
        .rev()
        .take(200)
        .filter(|t| matches!(t.status, TraceStatus::Dropped(_)) && now.saturating_sub(t.t_end) < 2_000)
        .filter_map(|t| net.devices.get(&t.to.0).map(|d| to_screen(d.pos)))
        .collect();
    for p in recent {
        let arm = 7.0;
        for d in [vec2(arm, arm), vec2(arm, -arm)] {
            painter.line_segment([p - d, p + d], Stroke::new(6.0, Color32::WHITE));
            painter.line_segment([p - d, p + d], Stroke::new(3.0, Color32::RED));
        }
    }

    // hint overlay
    let (click, cancel) = if app.touch_style { ("タップ", "🖱 でキャンセル") } else { ("クリック", "右クリック/Escでキャンセル") };
    let hint = match app.tool {
        Tool::Place(t) => Some(format!("{click}した位置に {} を配置 ({cancel})", t.label())),
        Tool::Connect => Some(match app.connect_from {
            None => format!("接続元の機器を{click}"),
            Some(a) => format!("{} の接続先を{click}", net.devices.get(&a).map(|d| d.name.as_str()).unwrap_or("?")),
        }),
        Tool::Delete => Some(format!("削除する機器/ケーブル/壁を{click}")),
        Tool::Wall => Some(format!("ドラッグで壁を描く ({cancel})")),
        Tool::Select => None,
    };
    let mut labels = Labels::new(&painter, rect);
    if let Some(h) = hint {
        let r = painter.text(rect.left_top() + vec2(12.0, 10.0), Align2::LEFT_TOP, &h, FontId::proportional(14.0), Color32::from_rgb(30, 80, 160));
        labels.block(r);
    }
    if net.devices.is_empty() {
        painter.text(
            rect.center(),
            Align2::CENTER_CENTER,
            "左のパネルから機器を追加するか、メニュー「サンプル」を開いてください",
            FontId::proportional(16.0),
            Color32::from_gray(120),
        );
    }
    if !running {
        let r = painter.text(rect.right_top() + vec2(-12.0, 10.0), Align2::RIGHT_TOP, "⏸ 一時停止中", FontId::proportional(15.0), Color32::from_rgb(200, 80, 40));
        labels.block(r);
    }

    // ---------------- text ----------------
    let r = R * zoom;
    let mut shown: Vec<&Device> = net.devices.values().filter(|d| rect.expand(r).contains(to_screen(d.pos))).collect();
    for d in &shown {
        labels.block(Rect::from_center_size(to_screen(d.pos), egui::Vec2::splat(2.0 * r)));
    }
    // what somebody is looking at comes first
    let important = |d: &Device| app.selected == Selection::Device(d.id) || hovered_dev == Some(d.id);
    shown.sort_by_key(|d| !important(d));
    let scale = ts * zoom.clamp(0.7, 1.3);
    let blocks = shown.iter().map(|d| {
        let mut lines = vec![labels.line(&d.name, FontId::proportional(13.0 * scale), Color32::from_gray(30), None)];
        if app.show_labels && zoom > 0.6 / ts {
            let addresses = d.ip.iter().flat_map(|ip| &ip.ifaces).filter_map(|i| match (i.addr, i.dhcp_client) {
                (Some(a), _) => Some(a.to_string()),
                (None, true) if i.enabled => Some("DHCP…".into()),
                _ => None,
            });
            lines.extend(addresses.take(3).map(|a| labels.line(a, FontId::monospace(10.5 * ts), Color32::from_rgb(40, 90, 160), None)));
        }
        Block { centre: to_screen(d.pos), lines }
    }).collect();
    labels.names(r, blocks);
    for d in &shown {
        let lines = device_badges(d, app.stp_vlan).into_iter()
            .map(|(text, color)| labels.line(text, FontId::proportional(9.5 * ts), Color32::WHITE, Some(color))).collect();
        labels.badges(to_screen(d.pos), r, lines);
    }
    cable_texts.sort_by_key(|t| !t.3);
    for (places, text, color, _) in cable_texts {
        let line = labels.line(text, FontId::proportional(10.0 * ts), color, None);
        labels.at(places, line);
    }
    for (places, text, color) in bands {
        let line = labels.line(text, FontId::proportional(10.0 * ts), color, None);
        labels.at(places, line);
    }
    for (id, p, class) in &packets {
        let sel = app.selected_trace == Some(*id);
        if zoom > 0.8 && (packets.len() <= 128 || sel || hovered_packet == Some(*id)) {
            let line = labels.line(util::proto_label(*class), FontId::proportional(9.5 * ts), util::proto_color(*class).gamma_multiply(0.9), None);
            let d = if sel { 18.0 } else { 16.0 } * ts;
            labels.at([vec2(0.0, -d), vec2(0.0, d), vec2(2.0 * d, 0.0), vec2(-2.0 * d, 0.0)].map(|v| *p + v), line);
        }
    }
    labels.paint();
    if app.tool == Tool::Wall {
        egui::Area::new(egui::Id::unique("wall-material")).fixed_pos(rect.left_top() + vec2(10.0, 32.0)).constrain_to(rect).show(ui.ctx(), |ui| {
            egui::Frame::popup(ui.style()).show(ui, |ui| {
                ui.horizontal_wrapped(|ui| {
                    ui.set_max_width(rect.width() - 40.0);
                    for m in netsim_core::wifi::Material::ALL {
                        let loss = m.loss(netsim_core::wifi::Band::Ghz5);
                        ui.selectable_value(&mut app.wall, m, egui::RichText::new(format!("{} -{loss:.0}dB", m.name())).color(wall_color(m)));
                    }
                });
            });
        });
    }
    device_menu(app, ui, &mut s.net);
}

fn wall_color(m: netsim_core::wifi::Material) -> Color32 {
    use netsim_core::wifi::Material::*;
    match m {
        Glass => Color32::from_rgb(70, 160, 200),
        Board => Color32::from_rgb(145, 120, 70),
        Brick => Color32::from_rgb(180, 90, 60),
        Concrete => Color32::from_rgb(110, 110, 120),
        Metal => Color32::from_rgb(60, 70, 100),
    }
}

/// The menu a long press on a device opens.
fn device_menu(app: &mut YyApp, ui: &egui::Ui, net: &mut netsim_core::Network) {
    let Some((id, at)) = app.device_menu else { return };
    let Some(dev) = net.devices.get(&id) else {
        app.device_menu = None;
        return;
    };
    let (name, has_ip) = (dev.name.clone(), dev.ip.is_some());
    let mut close = false;
    let area = egui::Area::new(egui::Id::unique("device-long-press-menu"))
        .order(egui::Order::Foreground)
        .fixed_pos(at + vec2(8.0, 8.0))
        .constrain(true)
        .show(ui.ctx(), |ui| {
            egui::Frame::popup(ui.style()).show(ui, |ui| {
                ui.set_min_width(200.0);
                ui.strong(&name);
                ui.separator();
                if ui.button("⚙ 設定・状態を開く").clicked() {
                    app.selected = Selection::Device(id);
                    app.ensure_visible = Some(id);
                    close = true;
                }
                if has_ip && ui.button("🖥 ターミナル").clicked() {
                    app.terminal.open(id);
                    close = true;
                }
                if has_ip && ui.button("🛡 iptables").clicked() {
                    app.iptables.open(net, id);
                    close = true;
                }
                if ui.button("🔍 パケットを分析").clicked() {
                    app.edits.request = Some(crate::util::Request::Capture(netsim_core::analyze::Point::Device(id)));
                    close = true;
                }
                if ui.button("🔌 ここからケーブル接続").clicked() {
                    app.tool = Tool::Connect;
                    app.connect_from = Some(id);
                    app.status = format!("{name} の接続先をタップ");
                    close = true;
                }
                if ui.button("🗑 削除").clicked() {
                    net.remove_device(id);
                    app.selected = Selection::None;
                    app.edits.clear();
                    close = true;
                }
            });
        });
    // a tap anywhere else closes it (not the release of the long press)
    let outside = ui.input(|i| i.pointer.any_pressed() && i.pointer.interact_pos().is_some_and(|p| !area.response.rect.contains(p)));
    if close || outside {
        app.device_menu = None;
    }
}

fn dist_to_segment(p: Pos2, a: Pos2, b: Pos2) -> f32 {
    let ab = b - a;
    let t = ((p - a).dot(ab) / ab.length_sq().max(1e-3)).clamp(0.0, 1.0);
    (a + ab * t).distance(p)
}

pub fn device_color(t: DeviceType) -> Color32 {
    match t {
        DeviceType::Pc => Color32::from_rgb(90, 140, 210),
        DeviceType::Server => Color32::from_rgb(70, 100, 160),
        DeviceType::Router => Color32::from_rgb(40, 150, 120),
        DeviceType::Firewall => Color32::from_rgb(200, 80, 60),
        DeviceType::L3Switch => Color32::from_rgb(110, 90, 190),
        DeviceType::Switch => Color32::from_rgb(60, 120, 180),
        DeviceType::Hub => Color32::from_rgb(140, 140, 140),
        DeviceType::Internet => Color32::from_rgb(120, 170, 220),
        DeviceType::PrivateEndpoint => Color32::from_rgb(30, 125, 135),
        DeviceType::LoadBalancer => Color32::from_rgb(200, 120, 30),
        DeviceType::Proxy => Color32::from_rgb(120, 110, 60),
        DeviceType::Waf => Color32::from_rgb(180, 60, 110),
        DeviceType::Ips => Color32::from_rgb(160, 50, 50),
        DeviceType::FileServer => Color32::from_rgb(60, 120, 140),
        DeviceType::VpnGateway => Color32::from_rgb(90, 80, 170),
        DeviceType::AccessPoint => Color32::from_rgb(30, 150, 210),
        DeviceType::WirelessController => Color32::from_rgb(20, 110, 170),
        DeviceType::RadiusServer => Color32::from_rgb(130, 80, 150),
        DeviceType::Laptop | DeviceType::Smartphone => Color32::from_rgb(90, 140, 210),
        DeviceType::IpPhone => Color32::from_rgb(50, 130, 130),
        DeviceType::Pbx => Color32::from_rgb(30, 105, 110),
        DeviceType::Printer => Color32::from_rgb(110, 115, 125),
        DeviceType::Camera => Color32::from_rgb(85, 90, 105),
        DeviceType::DirectoryServer => Color32::from_rgb(50, 90, 170),
        DeviceType::MailServer => Color32::from_rgb(170, 100, 50),
        DeviceType::MonitorServer => Color32::from_rgb(50, 120, 80),
        DeviceType::IdentityProvider => Color32::from_rgb(0, 110, 190),
        DeviceType::Swg => Color32::from_rgb(150, 75, 40),
    }
}

/// Radio waves going up from a point.
fn waves(p: &egui::Painter, from: Pos2, r: f32, stroke: Stroke) {
    p.circle_filled(from, stroke.width * 1.2, stroke.color);
    for k in [0.35, 0.65, 0.95] {
        let arc = (0..=8).map(|i| {
            let a = (-135.0 + 90.0 * i as f32 / 8.0).to_radians();
            from + vec2(a.cos(), a.sin()) * r * k
        });
        p.add(Shape::line(arc.collect(), stroke));
    }
}

fn signal_color(dbm: f32) -> Color32 {
    match dbm {
        s if s > -60.0 => Color32::from_rgb(40, 160, 80),
        s if s > -72.0 => Color32::from_rgb(220, 150, 20),
        _ => Color32::from_rgb(210, 70, 60),
    }
}

/// Reach of the access points, and who is connected where. Returns the names
/// of the bands: (places, text, colour).
fn draw_wireless(p: &egui::Painter, net: &netsim_core::Network, selected: Selection, path: &HashSet<u32>, to_screen: &impl Fn([f32; 2]) -> Pos2, zoom: f32) -> Vec<(Vec<Pos2>, &'static str, Color32)> {
    use netsim_core::wifi;
    let mut names = vec![];
    let chosen = match selected {
        Selection::Device(id) => net.devices.get(&id),
        _ => None,
    };
    for w in &net.walls {
        p.line_segment([to_screen(w.a), to_screen(w.b)], Stroke::new(5.0 * zoom.max(0.5), wall_color(w.material)));
    }
    // the reach is of interest while placing access points and stations
    let all = chosen.is_some_and(|d| d.sta.is_some() || d.wlc.is_some());
    for d in net.devices.values() {
        let Some(ap) = &d.ap else { continue };
        if !all && chosen.map(|c| c.id) != Some(d.id) {
            continue;
        }
        for r in ap.radios.iter().filter(|r| r.enabled) {
            let blue = if r.band == wifi::Band::Ghz2 { Color32::from_rgb(30, 150, 210) } else { Color32::from_rgb(120, 90, 200) };
            let c = to_screen(d.pos);
            const RAYS: u32 = 240;
            let edge: Vec<Pos2> = (0..RAYS).map(|k| {
                let a = std::f32::consts::TAU * k as f32 / RAYS as f32;
                let reach = net.reach(f32::from(r.power_dbm), r.band, wifi::JOIN, d.pos, a);
                to_screen([d.pos[0] + reach * a.cos(), d.pos[1] + reach * a.sin()])
            }).collect();
            // (walls make it ragged: a fan around the access point)
            let mut fan = egui::Mesh::default();
            fan.colored_vertex(c, blue.gamma_multiply(0.08));
            for e in &edge {
                fan.colored_vertex(*e, blue.gamma_multiply(0.08));
            }
            for k in 0..RAYS {
                fan.add_triangle(0, k + 1, (k + 1) % RAYS + 1);
            }
            p.add(Shape::mesh(fan));
            // on the line: the lowest point first, then all around
            let low = edge.iter().enumerate().max_by(|a, b| a.1.y.total_cmp(&b.1.y)).map_or(0, |x| x.0);
            names.push(((0..RAYS as usize).step_by(10).map(|k| edge[(low + k) % edge.len()]).collect(), r.band.name(), blue));
            p.add(Shape::closed_line(edge, Stroke::new(1.2, blue.gamma_multiply(0.6))));
        }
    }
    for d in net.devices.values() {
        let Some(s) = d.sta.as_ref().filter(|_| d.wifi_connected()) else { continue };
        let ap = net.devices.values().find(|a| a.ap.as_ref().is_some_and(|x| x.owns(a.id, s.rt.bssid)));
        let (Some(ap), Some(seen)) = (ap, s.rt.seen.get(&s.rt.bssid)) else { continue };
        let on = path.contains(&netsim_core::network::AIR);
        let stroke = Stroke::new(if on { 2.5 } else { 1.6 }, signal_color(seen.signal));
        let line = [to_screen(ap.pos), to_screen(d.pos)];
        p.extend(Shape::dashed_line(&line, stroke, 3.0, 5.0));
    }
    names
}

/// What a device does besides the usual: (text, colour).
fn device_badges(d: &Device, stp_vlan: u16) -> Vec<(String, Color32)> {
    use netsim_core::packet::ProtoClass;
    let mut v = vec![];
    if d.switch.as_ref().and_then(|s| s.stp_instance(stp_vlan).filter(|i| s.stp.enabled && i.is_root() && i.has_peers())).is_some() {
        v.push(("ROOT".into(), Color32::from_rgb(150, 110, 70)));
    }
    v.extend(crate::office::badges(d));
    v.extend(equipment_badges(d));
    let Some(ip) = &d.ip else { return v };
    if ip.ospf.enabled {
        let full = ip.rt.ospf.neighbors.values().filter(|n| n.state == NbrState::Full).count();
        v.push((format!("OSPF {full}"), util::proto_color(ProtoClass::Ospf)));
    }
    if ip.services.dns {
        v.push(("DNS".into(), util::proto_color(ProtoClass::Dns)));
    }
    if !ip.netfilter.is_empty() || !ip.linux.v6.is_empty() {
        v.push(("iptables".into(), util::layer_color(netsim_core::Layer::Acl)));
    }
    v
}

/// What the special equipment is doing: (text, colour), three at most.
fn equipment_badges(d: &Device) -> Vec<(String, Color32)> {
    use netsim_core::packet::ProtoClass;
    use netsim_core::tunnel::TunnelKind;
    let mut v = vec![];
    let wired = d.ports.iter().any(|p| p.link.is_some());
    if let Some(s) = d.sta.as_ref().filter(|s| s.enabled && (!wired || d.wifi_connected())) {
        match s.rt.seen.get(&s.rt.bssid).filter(|_| d.wifi_connected()) {
            Some(x) => v.push((format!("{:.0}dBm", x.signal), signal_color(x.signal))),
            None => v.push(("圏外".into(), Color32::GRAY)),
        }
    }
    if let Some(a) = &d.ap {
        v.push((format!("端末 {}", a.rt.clients.values().filter(|c| c.up()).count()), util::proto_color(ProtoClass::Wireless)));
    }
    if let Some(w) = &d.wlc {
        v.push((format!("AP {}", w.rt.aps.len()), util::proto_color(ProtoClass::Wireless)));
    }
    let Some(ip) = &d.ip else { return v };
    if ip.vrrp.iter().any(|g| g.rt.state == netsim_core::vrrp::VrrpState::Master) {
        v.push(("VRRP主".into(), util::proto_color(ProtoClass::Redundancy)));
    }
    if !ip.lb.is_empty() {
        let (mut up, mut all) = (0, 0);
        for m in ip.rt.lb.members.iter().flatten() {
            all += 1;
            up += usize::from(m.up != Some(false));
        }
        let color = if up == all { Color32::from_rgb(40, 150, 80) } else { Color32::from_rgb(210, 70, 60) };
        v.push((format!("稼働 {up}/{all}"), color));
    }
    if !ip.ipsec.is_empty() {
        let up = (0..ip.ipsec.len()).filter(|c| ip.ipsec_up(*c)).count();
        v.push((format!("IPsec {up}/{}", ip.ipsec.len()), util::proto_color(ProtoClass::Tunnel)));
    }
    if ip.tunnels.iter().any(|t| matches!(t.kind, TunnelKind::WireGuard(_))) {
        v.push(("WireGuard".into(), util::proto_color(ProtoClass::Tunnel)));
    }
    let hits = ip.rt.security.blocked + ip.rt.security.detected;
    if hits > 0 {
        v.push((format!("検知 {hits}"), Color32::from_rgb(200, 40, 40)));
    }
    v.truncate(3);
    v
}

fn draw_device(p: &egui::Painter, c: Pos2, r: f32, t: DeviceType, selected: bool, hovered: bool) {
    let col = device_color(t);
    let white = Color32::WHITE;
    let outline = if selected {
        Stroke::new(3.0, Color32::from_rgb(255, 150, 30))
    } else if hovered {
        Stroke::new(2.0, Color32::from_rgb(40, 110, 220))
    } else {
        Stroke::new(1.0, col.gamma_multiply(0.6))
    };
    let thin = Stroke::new(1.6 * (r / R).max(0.5), white);
    match t {
        DeviceType::Internet => {
            let parts = [(-0.45, 0.15, 0.5), (0.0, -0.15, 0.62), (0.45, 0.12, 0.5), (0.0, 0.28, 0.5)];
            for (dx, dy, rr) in parts {
                p.circle_filled(c + vec2(dx * r, dy * r), rr * r, col);
            }
            if selected || hovered {
                for (dx, dy, rr) in parts {
                    p.circle_stroke(c + vec2(dx * r, dy * r), rr * r, outline);
                }
                for (dx, dy, rr) in parts {
                    p.circle_filled(c + vec2(dx * r, dy * r), rr * r - 1.5, col);
                }
            }
            p.text(c + vec2(0.0, 0.05 * r), Align2::CENTER_CENTER, "WAN", FontId::proportional(0.45 * r), white);
        }
        DeviceType::LoadBalancer | DeviceType::Proxy | DeviceType::Waf | DeviceType::Ips | DeviceType::VpnGateway | DeviceType::WirelessController | DeviceType::RadiusServer
        | DeviceType::Pbx | DeviceType::DirectoryServer | DeviceType::MailServer | DeviceType::MonitorServer | DeviceType::IdentityProvider | DeviceType::Swg => {
            let rect = Rect::from_center_size(c, vec2(1.9 * r, 1.4 * r));
            p.rect_filled(rect, 5.0, col);
            p.rect_stroke(rect, 5.0, outline, StrokeKind::Outside);
            p.text(c + vec2(0.0, 0.4 * r), Align2::CENTER_CENTER, t.prefix(), FontId::proportional(0.4 * r), white);
            let o = c + vec2(0.0, -0.22 * r);
            let w = 0.5 * r;
            match t {
                // one in, several out
                DeviceType::LoadBalancer => {
                    for y in [-0.3, 0.0, 0.3] {
                        p.arrow(o - vec2(w, 0.0), vec2(2.0 * w, y * r), thin);
                    }
                }
                // in, and a new connection out
                DeviceType::Proxy => {
                    p.arrow(o - vec2(1.3 * w, 0.0), vec2(w, 0.0), thin);
                    p.circle_stroke(o, 0.12 * r, thin);
                    p.arrow(o + vec2(0.3 * w, 0.0), vec2(w, 0.0), thin);
                }
                DeviceType::Waf => {
                    let s = [(-0.4, -0.3), (0.4, -0.3), (0.4, 0.05), (0.0, 0.35), (-0.4, 0.05)];
                    p.add(Shape::closed_line(s.iter().map(|(x, y)| o + vec2(*x, *y * 0.85) * r).collect(), thin));
                }
                // a magnifying glass on the wire
                DeviceType::Ips => {
                    p.line_segment([o - vec2(1.4 * w, 0.0), o + vec2(1.4 * w, 0.0)], thin);
                    p.circle(o, 0.24 * r, col, thin);
                    p.line_segment([o + vec2(0.17, 0.17) * r, o + vec2(0.34, 0.34) * r], thin);
                }
                // a key
                DeviceType::RadiusServer => {
                    p.circle_stroke(o - vec2(0.3 * r, 0.0), 0.17 * r, thin);
                    p.line_segment([o - vec2(0.13 * r, 0.0), o + vec2(0.5 * r, 0.0)], thin);
                    for x in [0.3, 0.48] {
                        p.line_segment([o + vec2(x * r, 0.0), o + vec2(x * r, 0.18 * r)], thin);
                    }
                }
                // a person in front of a cloud
                DeviceType::IdentityProvider => {
                    for (x, y, s) in [(-0.38, 0.05, 0.2), (0.38, 0.05, 0.2), (0.0, -0.08, 0.34)] {
                        p.circle_filled(o + vec2(x, y) * r, s * r, white);
                    }
                    p.circle_filled(o + vec2(0.0, -0.15 * r), 0.11 * r, col);
                    p.rect_filled(Rect::from_center_size(o + vec2(0.0, 0.1 * r), vec2(0.36, 0.2) * r), 0.09 * r, col);
                }
                // the globe behind a gate
                DeviceType::Swg => {
                    let g = o + vec2(0.3 * r, 0.0);
                    p.circle_stroke(g, 0.27 * r, thin);
                    p.line_segment([g - vec2(0.27 * r, 0.0), g + vec2(0.27 * r, 0.0)], thin);
                    p.line_segment([g - vec2(0.0, 0.27 * r), g + vec2(0.0, 0.27 * r)], thin);
                    p.line_segment([o + vec2(-0.1, -0.3) * r, o + vec2(-0.1, 0.3) * r], thin);
                    p.arrow(o - vec2(0.65 * r, 0.0), vec2(0.45 * r, 0.0), thin);
                }
                // a switchboard
                DeviceType::Pbx => {
                    for x in [-0.45, 0.0, 0.45] {
                        p.circle_stroke(o + vec2(x * r, 0.12 * r), 0.1 * r, thin);
                        p.line_segment([o + vec2(x * r, 0.0), o + vec2(0.0, -0.28 * r)], thin);
                    }
                }
                // a tree
                DeviceType::DirectoryServer => {
                    let dot = |x: f32, y: f32| p.rect_filled(Rect::from_center_size(o + vec2(x, y) * r, vec2(0.2, 0.16) * r), 1.0, white);
                    for x in [-0.45, 0.0, 0.45] {
                        p.line_segment([o + vec2(0.0, -0.25 * r), o + vec2(x * r, 0.2 * r)], thin);
                        dot(x, 0.2);
                    }
                    dot(0.0, -0.25);
                }
                // an envelope
                DeviceType::MailServer => {
                    let e = Rect::from_center_size(o, vec2(1.0, 0.6) * r);
                    p.rect_stroke(e, 1.0, thin, StrokeKind::Middle);
                    p.add(Shape::line(vec![e.left_top(), e.center() + vec2(0.0, 0.08 * r), e.right_top()], thin));
                }
                // a curve
                DeviceType::MonitorServer => {
                    let s = [(-0.6, 0.15), (-0.3, 0.15), (-0.15, -0.3), (0.1, 0.3), (0.25, 0.0), (0.6, 0.0)];
                    p.add(Shape::line(s.iter().map(|(x, y)| o + vec2(*x, *y) * r).collect(), thin));
                }
                // a padlock
                DeviceType::VpnGateway => {
                    p.circle_stroke(o - vec2(0.0, 0.1 * r), 0.17 * r, thin);
                    p.rect_filled(Rect::from_center_size(o + vec2(0.0, 0.12 * r), vec2(0.5, 0.34) * r), 2.0, white);
                }
                _ => waves(p, o + vec2(0.0, 0.25 * r), r * 0.6, thin),
            }
        }
        DeviceType::AccessPoint => {
            let rect = Rect::from_center_size(c + vec2(0.0, 0.35 * r), vec2(1.9 * r, 0.7 * r));
            p.rect_filled(rect, 0.3 * r, col);
            p.rect_stroke(rect, 0.3 * r, outline, StrokeKind::Outside);
            p.text(rect.center(), Align2::CENTER_CENTER, "AP", FontId::proportional(0.45 * r), white);
            waves(p, c + vec2(0.0, -0.1 * r), r, Stroke::new(thin.width * 1.3, col));
        }
        DeviceType::FileServer => {
            let rect = Rect::from_center_size(c + vec2(0.0, 0.1 * r), vec2(1.8 * r, 1.3 * r));
            let tab = Rect::from_min_size(rect.min - vec2(0.0, 0.25 * r), vec2(0.8 * r, 0.4 * r));
            p.rect_filled(tab, 3.0, col);
            p.rect_filled(rect, 4.0, col);
            p.rect_stroke(rect, 4.0, outline, StrokeKind::Outside);
            p.text(rect.center(), Align2::CENTER_CENTER, "FILE", FontId::proportional(0.5 * r), white);
        }
        DeviceType::Laptop => {
            let screen = Rect::from_center_size(c + vec2(0.0, -0.2 * r), vec2(1.5 * r, 1.1 * r));
            p.rect_filled(screen, 3.0, col);
            p.rect_stroke(screen, 3.0, outline, StrokeKind::Outside);
            p.rect_filled(screen.shrink(0.14 * r), 2.0, Color32::from_rgb(200, 225, 250));
            let s = [(-0.75, 0.4), (0.75, 0.4), (1.0, 0.7), (-1.0, 0.7)];
            p.add(Shape::convex_polygon(s.iter().map(|(x, y)| c + vec2(*x, *y) * r).collect(), col, Stroke::NONE));
        }
        DeviceType::Smartphone => {
            let body = Rect::from_center_size(c, vec2(1.0 * r, 1.8 * r));
            p.rect_filled(body, 0.18 * r, col);
            p.rect_stroke(body, 0.18 * r, outline, StrokeKind::Outside);
            p.rect_filled(Rect::from_center_size(c - vec2(0.0, 0.06 * r), vec2(0.78 * r, 1.35 * r)), 2.0, Color32::from_rgb(200, 225, 250));
            p.circle_filled(c + vec2(0.0, 0.76 * r), 0.07 * r, white);
        }
        DeviceType::IpPhone => {
            let body = Rect::from_center_size(c + vec2(0.0, 0.15 * r), vec2(1.7 * r, 1.3 * r));
            p.rect_filled(body, 4.0, col);
            p.rect_stroke(body, 4.0, outline, StrokeKind::Outside);
            p.rect_filled(Rect::from_min_size(body.min + vec2(0.7, 0.2) * r, vec2(0.8, 0.4) * r), 2.0, Color32::from_rgb(200, 225, 250));
            for (i, j) in (0..3).flat_map(|i| (0..2).map(move |j| (i, j))) {
                p.circle_filled(body.min + vec2(0.82 + 0.28 * i as f32, 0.8 + 0.25 * j as f32) * r, 0.07 * r, white);
            }
            // the handset
            let h = Stroke::new(0.18 * r, white);
            p.line_segment([body.min + vec2(0.28, 0.3) * r, body.min + vec2(0.28, 1.0) * r], h);
            for y in [0.25, 1.05] {
                p.rect_filled(Rect::from_center_size(body.min + vec2(0.34, y) * r, vec2(0.34, 0.22) * r), 2.0, white);
            }
        }
        DeviceType::Printer => {
            let body = Rect::from_center_size(c + vec2(0.0, 0.1 * r), vec2(1.9 * r, 0.9 * r));
            let paper = Color32::from_rgb(235, 240, 248);
            p.rect_filled(Rect::from_center_size(c + vec2(0.0, -0.55 * r), vec2(1.1 * r, 0.7 * r)), 1.0, paper);
            p.rect_filled(body, 4.0, col);
            p.rect_stroke(body, 4.0, outline, StrokeKind::Outside);
            let out = Rect::from_center_size(c + vec2(0.0, 0.55 * r), vec2(1.2 * r, 0.7 * r));
            p.rect_filled(out, 1.0, paper);
            for y in [0.25, 0.5] {
                let y = out.top() + y * r;
                p.line_segment([pos2(out.left() + 0.15 * r, y), pos2(out.right() - 0.15 * r, y)], Stroke::new(thin.width, col));
            }
            p.circle_filled(body.right_top() + vec2(-0.2, 0.2) * r, 0.08 * r, Color32::from_rgb(120, 240, 140));
        }
        DeviceType::Camera => {
            let body = Rect::from_center_size(c - vec2(0.1 * r, 0.1 * r), vec2(1.6 * r, 0.9 * r));
            p.line_segment([c + vec2(-0.3, 0.3) * r, c + vec2(-0.6, 0.85) * r], Stroke::new(0.18 * r, col));
            p.rect_filled(body, 0.2 * r, col);
            p.rect_stroke(body, 0.2 * r, outline, StrokeKind::Outside);
            p.circle(body.center() + vec2(0.35 * r, 0.0), 0.3 * r, Color32::from_rgb(200, 225, 250), thin);
            p.circle_filled(body.center() - vec2(0.5 * r, 0.2 * r), 0.07 * r, Color32::from_rgb(240, 90, 80));
        }
        DeviceType::PrivateEndpoint => {
            let rect = Rect::from_center_size(c, vec2(1.8 * r, 1.4 * r));
            p.rect_filled(rect, 5.0, col);
            p.rect_stroke(rect, 5.0, outline, StrokeKind::Outside);
            p.text(c, Align2::CENTER_CENTER, "PE", FontId::proportional(0.65 * r), white);
        }
        DeviceType::Router | DeviceType::L3Switch => {
            p.circle_filled(c, r, col);
            p.circle_stroke(c, r, outline);
            // four arrows
            let a = r * 0.55;
            for (d, inward) in [(vec2(1.0, 0.0), false), (vec2(-1.0, 0.0), true), (vec2(0.0, 1.0), false), (vec2(0.0, -1.0), true)] {
                let (s, e) = if inward { (c + d * a, c + d * 0.15 * r) } else { (c + d * 0.15 * r, c + d * a) };
                p.arrow(s, e - s, thin);
            }
            if t == DeviceType::L3Switch {
                p.text(c + vec2(0.0, r * 0.62), Align2::CENTER_CENTER, "L3", FontId::proportional(0.32 * r), white);
            }
        }
        DeviceType::Switch | DeviceType::Hub => {
            let rect = Rect::from_center_size(c, vec2(2.0 * r, 1.2 * r));
            p.rect_filled(rect, 5.0, col);
            p.rect_stroke(rect, 5.0, outline, StrokeKind::Outside);
            if t == DeviceType::Switch {
                let a = r * 0.6;
                p.arrow(c + vec2(-a, -0.22 * r), vec2(2.0 * a, 0.0), thin);
                p.arrow(c + vec2(a, 0.22 * r), vec2(-2.0 * a, 0.0), thin);
            } else {
                p.text(c, Align2::CENTER_CENTER, "HUB", FontId::proportional(0.45 * r), white);
            }
        }
        DeviceType::Firewall => {
            let rect = Rect::from_center_size(c, vec2(1.8 * r, 1.6 * r));
            p.rect_filled(rect, 3.0, col);
            p.rect_stroke(rect, 3.0, outline, StrokeKind::Outside);
            let rows = 4;
            for i in 1..rows {
                let y = rect.top() + rect.height() * i as f32 / rows as f32;
                p.line_segment([pos2(rect.left(), y), pos2(rect.right(), y)], thin);
            }
            for i in 0..rows {
                let y0 = rect.top() + rect.height() * i as f32 / rows as f32;
                let y1 = y0 + rect.height() / rows as f32;
                let off = if i % 2 == 0 { 0.33 } else { 0.66 };
                let x = rect.left() + rect.width() * off;
                p.line_segment([pos2(x, y0), pos2(x, y1)], thin);
            }
        }
        DeviceType::Pc => {
            let screen = Rect::from_center_size(c + vec2(0.0, -0.15 * r), vec2(1.8 * r, 1.25 * r));
            p.rect_filled(screen, 4.0, col);
            p.rect_stroke(screen, 4.0, outline, StrokeKind::Outside);
            p.rect_filled(screen.shrink(0.18 * r), 2.0, Color32::from_rgb(200, 225, 250));
            let base = Rect::from_center_size(c + vec2(0.0, 0.72 * r), vec2(1.0 * r, 0.18 * r));
            p.rect_filled(base, 2.0, col);
            p.line_segment([c + vec2(0.0, 0.48 * r), c + vec2(0.0, 0.63 * r)], Stroke::new(0.2 * r, col));
        }
        DeviceType::Server => {
            let rect = Rect::from_center_size(c, vec2(1.3 * r, 1.9 * r));
            p.rect_filled(rect, 4.0, col);
            p.rect_stroke(rect, 4.0, outline, StrokeKind::Outside);
            for i in 0..3 {
                let y = rect.top() + rect.height() * (0.22 + i as f32 * 0.28);
                p.line_segment([pos2(rect.left() + 0.2 * r, y), pos2(rect.right() - 0.45 * r, y)], thin);
                p.circle_filled(pos2(rect.right() - 0.25 * r, y), 0.08 * r, Color32::from_rgb(120, 240, 140));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Shared;
    use std::sync::{Arc, Mutex};

    #[test]
    fn a_fast_drag_keeps_the_device_grabbed_at_the_press_position() {
        let mut net = netsim_core::Network::new();
        let id = net.add_device(DeviceType::Router, [100.0, 100.0]);
        let shared = Arc::new(Mutex::new(Shared { net, running: false, speed: 1.0, skip_idle: true, bridge_on: false, hurry: false }));
        let ctx = egui::Context::default();
        let mut app = YyApp::with_context(&ctx, shared.clone());
        let input = |events| egui::RawInput {
            screen_rect: Some(Rect::from_min_size(Pos2::ZERO, vec2(640.0, 480.0))),
            events,
            ..Default::default()
        };
        let panel = |app: &mut YyApp, events| {
            let mut output = ctx.run_ui(input(events), |ui| {
                egui::CentralPanel::no_frame().show(ui, |ui| show(app, ui));
            });
            output.textures_delta.clear();
        };
        panel(&mut app, Vec::new());
        let start = pos2(105.0, 102.0);
        let end = pos2(190.0, 182.0);
        let button = |pos, pressed| egui::Event::PointerButton {
            pos, button: egui::PointerButton::Primary, pressed, modifiers: egui::Modifiers::NONE,
        };
        panel(&mut app, vec![egui::Event::PointerMoved(start), button(start, true), egui::Event::PointerMoved(end), button(end, false)]);
        assert_eq!(lock(&shared).net.devices[&id].pos, [185.0, 180.0]);
        assert_eq!(app.selected, Selection::Device(id));
        assert_eq!(app.pan, egui::Vec2::ZERO);
    }

    /// No text in the picture may cover another one, in any sample, at any size.
    #[test]
    fn labels_never_overlap() {
        fn texts(s: &egui::Shape, out: &mut Vec<(String, Rect)>) {
            match s {
                Shape::Text(t) => out.push((t.galley.text().into(), Rect::from_min_size(t.pos, t.galley.size()))),
                Shape::Vec(v) => v.iter().for_each(|s| texts(s, out)),
                _ => {}
            }
        }
        let check = |name: &str| {
            let mut net = netsim_core::presets::build(name);
            net.start_dhcp_clients();
            net.advance_to(20 * netsim_core::SEC);
            let ids: Vec<_> = net.devices.keys().copied().collect();
            let shared = Arc::new(Mutex::new(Shared { net, running: false, speed: 1.0, skip_idle: true, bridge_on: false, hurry: false }));
            for (size, touch) in [(vec2(830.0, 560.0), false), (vec2(412.0, 780.0), true)] {
                for selected in [None, ids.first(), ids.last()] {
                    let ctx = egui::Context::default();
                    let mut app = YyApp::with_context(&ctx, shared.clone());
                    (app.fit_request, app.touch_style, app.compact, app.portrait, app.auto_rotate) = (true, touch, touch, touch, touch);
                    app.selected = selected.map_or(Selection::None, |d| Selection::Device(*d));
                    let mut found = vec![];
                    for _ in 0..2 {
                        let input = egui::RawInput { screen_rect: Some(Rect::from_min_size(Pos2::ZERO, size)), ..Default::default() };
                        let mut out = ctx.run_ui(input, |ui| {
                            egui::CentralPanel::no_frame().show(ui, |ui| show(&mut app, ui));
                        });
                        found.clear();
                        out.shapes.iter().for_each(|s| texts(&s.shape, &mut found));
                        out.textures_delta.clear();
                    }
                    for (k, (a, ra)) in found.iter().enumerate() {
                        for (b, rb) in &found[k + 1..] {
                            assert!(!ra.shrink(0.5).intersects(rb.shrink(0.5)), "{name} {size:?}: {a} / {b}");
                        }
                    }
                    for d in lock(&shared).net.devices.values() {
                        assert!(found.iter().any(|f| f.0 == d.name), "{name} {size:?}: {} has no name", d.name);
                    }
                }
            }
        };
        std::thread::scope(|t| {
            for part in netsim_core::presets::PRESETS.chunks(netsim_core::presets::PRESETS.len().div_ceil(4)) {
                t.spawn(move || part.iter().for_each(|p| check(p.0)));
            }
        });
    }

    #[test]
    fn walls_are_drawn_and_deleted() {
        let shared = Arc::new(Mutex::new(Shared { net: netsim_core::Network::new(), running: false, speed: 1.0, skip_idle: true, bridge_on: false, hurry: false }));
        let ctx = egui::Context::default();
        let mut app = YyApp::with_context(&ctx, shared.clone());
        let panel = |app: &mut YyApp, events| {
            let input = egui::RawInput { screen_rect: Some(Rect::from_min_size(Pos2::ZERO, vec2(640.0, 480.0))), events, ..Default::default() };
            let mut output = ctx.run_ui(input, |ui| {
                egui::CentralPanel::no_frame().show(ui, |ui| show(app, ui));
            });
            output.textures_delta.clear();
        };
        let button = |pos, pressed| egui::Event::PointerButton { pos, button: egui::PointerButton::Primary, pressed, modifiers: egui::Modifiers::NONE };
        panel(&mut app, vec![]);
        (app.tool, app.wall) = (Tool::Wall, netsim_core::wifi::Material::Brick);
        let (a, b) = (pos2(203.0, 201.0), pos2(208.0, 398.0));
        panel(&mut app, vec![egui::Event::PointerMoved(a), button(a, true)]);
        panel(&mut app, vec![egui::Event::PointerMoved(b)]);
        panel(&mut app, vec![button(b, false)]);
        let walls = lock(&shared).net.walls.clone();
        assert_eq!(walls, [netsim_core::wifi::Wall { a: [200.0, 200.0], b: [200.0, 400.0], material: netsim_core::wifi::Material::Brick }]);
        assert_eq!(app.pan, egui::Vec2::ZERO);
        app.tool = Tool::Delete;
        let p = pos2(202.0, 300.0);
        panel(&mut app, vec![egui::Event::PointerMoved(p), button(p, true)]);
        panel(&mut app, vec![button(p, false)]);
        assert!(lock(&shared).net.walls.is_empty());
    }

    #[test]
    fn a_tap_selects_a_device_although_the_pointer_is_gone_on_release() {
        let mut net = netsim_core::Network::new();
        let id = net.add_device(DeviceType::Router, [100.0, 100.0]);
        let shared = Arc::new(Mutex::new(Shared { net, running: false, speed: 1.0, skip_idle: true, bridge_on: false, hurry: false }));
        let ctx = egui::Context::default();
        let mut app = YyApp::with_context(&ctx, shared.clone());
        let panel = |app: &mut YyApp, events| {
            let input = egui::RawInput {
                screen_rect: Some(Rect::from_min_size(Pos2::ZERO, vec2(640.0, 480.0))),
                events,
                ..Default::default()
            };
            let mut output = ctx.run_ui(input, |ui| {
                egui::CentralPanel::no_frame().show(ui, |ui| show(app, ui));
            });
            output.textures_delta.clear();
        };
        let tap = |app: &mut YyApp, pos| {
            let button = |pressed| egui::Event::PointerButton {
                pos, button: egui::PointerButton::Primary, pressed, modifiers: egui::Modifiers::NONE,
            };
            panel(app, vec![egui::Event::PointerMoved(pos), button(true)]);
            panel(app, vec![button(false), egui::Event::PointerGone]);
        };
        panel(&mut app, Vec::new());
        tap(&mut app, pos2(105.0, 102.0));
        assert_eq!(app.selected, Selection::Device(id));
        tap(&mut app, pos2(400.0, 300.0));
        assert_eq!(app.selected, Selection::None);
        // just outside the icon: only for fingers
        let beside = pos2(100.0 + R + 9.0, 100.0);
        tap(&mut app, beside);
        assert_eq!(app.selected, Selection::None);
        app.touch_style = true;
        tap(&mut app, beside);
        assert_eq!(app.selected, Selection::Device(id));
    }
}
