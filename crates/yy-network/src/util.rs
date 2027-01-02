use eframe::egui::{self, Color32};
use netsim_core::network::Layer;
use netsim_core::packet::ProtoClass;
use netsim_core::device::DeviceId;
use std::collections::HashMap;
use std::str::FromStr;
use std::sync::Arc;

/// Install a Japanese font so that the UI renders correctly: `font` is
/// given by the web version (downloaded next to the page); the desktop
/// version loads one from the OS (Windows ships Yu Gothic / Meiryo / MS Gothic).
/// Where floating windows go on a phone (set each frame by the app).
pub fn phone_area_id() -> egui::Id {
    egui::Id::unique("yy-phone-window-area")
}

/// The compact (phone) layout is in use.
pub fn is_phone(ctx: &egui::Context) -> bool {
    ctx.data(|d| d.get_temp::<egui::Rect>(phone_area_id())).is_some()
}

/// On a phone, a floating window fills the space between the bars instead
/// of floating (too small to move and resize with a finger).
pub fn phone_window<'a>(window: egui::Window<'a>, ctx: &egui::Context) -> egui::Window<'a> {
    match ctx.data(|d| d.get_temp::<egui::Rect>(phone_area_id())) {
        Some(area) => window.fixed_rect(area.shrink(2.0)).collapsible(false),
        None => window,
    }
}

pub fn install_fonts(ctx: &egui::Context, font: Option<Vec<u8>>) {
    let mut fonts = egui::FontDefinitions::default();
    if let Some(bytes) = font {
        fonts.font_data.insert("jp".into(), Arc::new(egui::FontData::from_owned(bytes)));
        for fam in [egui::FontFamily::Proportional, egui::FontFamily::Monospace] {
            fonts.families.entry(fam).or_default().push("jp".into());
        }
        ctx.set_fonts(fonts);
        return;
    }
    let candidates: &[(&str, u32)] = &[
        (r"C:\Windows\Fonts\YuGothM.ttc", 0),
        (r"C:\Windows\Fonts\meiryo.ttc", 0),
        (r"C:\Windows\Fonts\BIZ-UDGothicR.ttc", 0),
        (r"C:\Windows\Fonts\msgothic.ttc", 0),
        ("/usr/share/fonts/opentype/noto/NotoSansCJK-Regular.ttc", 0),
        ("/usr/share/fonts/noto-cjk/NotoSansCJK-Regular.ttc", 0),
        ("/usr/share/fonts/truetype/noto/NotoSansCJK-Regular.ttc", 0),
        ("/usr/share/fonts/opentype/ipafont-gothic/ipagp.ttf", 0),
        ("/usr/share/fonts/truetype/fonts-japanese-gothic.ttf", 0),
        ("/usr/share/fonts/truetype/wqy/wqy-zenhei.ttc", 0),
        ("/System/Library/Fonts/ヒラギノ角ゴシック W3.ttc", 0),
        // Android
        ("/system/fonts/NotoSansCJK-Regular.ttc", 0),
        ("/system/fonts/NotoSansJP-Regular.otf", 0),
        ("/system/fonts/DroidSansJapanese.ttf", 0),
        ("/system/fonts/DroidSansFallback.ttf", 0),
        ("/system/fonts/NotoSansCJKjp-Regular.otf", 0),
    ];
    for (path, index) in candidates {
        if let Ok(bytes) = std::fs::read(path) {
            let mut data = egui::FontData::from_owned(bytes);
            data.index = *index;
            fonts.font_data.insert("jp".into(), Arc::new(data));
            for fam in [egui::FontFamily::Proportional, egui::FontFamily::Monospace] {
                fonts.families.entry(fam).or_default().push("jp".into());
            }
            break;
        }
    }
    ctx.set_fonts(fonts);
}

pub fn proto_color(c: ProtoClass) -> Color32 {
    match c {
        ProtoClass::Arp => Color32::from_rgb(232, 180, 40),
        ProtoClass::Icmp => Color32::from_rgb(60, 180, 90),
        ProtoClass::Tcp => Color32::from_rgb(70, 130, 230),
        ProtoClass::Udp => Color32::from_rgb(160, 100, 220),
        ProtoClass::Dhcp => Color32::from_rgb(240, 120, 50),
        ProtoClass::Dns => Color32::from_rgb(40, 190, 200),
        ProtoClass::Stp => Color32::from_rgb(150, 110, 70),
        ProtoClass::Ospf => Color32::from_rgb(230, 90, 160),
        ProtoClass::Redundancy => Color32::from_rgb(120, 140, 60),
        ProtoClass::Tunnel => Color32::from_rgb(90, 80, 170),
        ProtoClass::Wireless => Color32::from_rgb(30, 150, 210),
        ProtoClass::Media => Color32::from_rgb(220, 80, 80),
        ProtoClass::Manage => Color32::from_rgb(80, 130, 110),
        ProtoClass::Other => Color32::GRAY,
    }
}

pub fn proto_label(c: ProtoClass) -> &'static str {
    match c {
        ProtoClass::Arp => "ARP",
        ProtoClass::Icmp => "ICMP",
        ProtoClass::Tcp => "TCP",
        ProtoClass::Udp => "UDP",
        ProtoClass::Dhcp => "DHCP",
        ProtoClass::Dns => "DNS",
        ProtoClass::Stp => "STP",
        ProtoClass::Ospf => "OSPF",
        ProtoClass::Redundancy => "冗長化",
        ProtoClass::Tunnel => "VPN",
        ProtoClass::Media => "電話・映像",
        ProtoClass::Manage => "管理",
        ProtoClass::Wireless => "無線",
        ProtoClass::Other => "他",
    }
}

pub fn layer_color(l: Layer) -> Color32 {
    match l {
        Layer::Phy => Color32::from_rgb(130, 130, 130),
        Layer::L2 => Color32::from_rgb(220, 160, 40),
        Layer::L3 => Color32::from_rgb(60, 170, 90),
        Layer::L4 => Color32::from_rgb(70, 130, 230),
        Layer::App => Color32::from_rgb(170, 100, 220),
        Layer::Nat => Color32::from_rgb(230, 100, 60),
        Layer::Acl => Color32::from_rgb(220, 60, 60),
        Layer::Sys => Color32::from_rgb(120, 120, 160),
    }
}

/// Text-edit buffers for fields that must parse before being applied.
#[derive(Default)]
pub struct Edits {
    bufs: HashMap<String, String>,
    /// What a button among the settings wants from the application.
    pub request: Option<Request>,
}

pub enum Request {
    /// The guide for a real PC in the domain of this device.
    Join(DeviceId),
    /// Study the packets at this place.
    Capture(netsim_core::analyze::Point),
    /// The browser of a device.
    Browse(DeviceId, String),
    /// A command in the terminal of a device.
    Run(DeviceId, String),
}

impl Edits {
    pub fn clear(&mut self) {
        self.bufs.clear();
    }

    /// Text that is being typed and belongs to nothing yet.
    pub fn draft(&mut self, key: &str) -> &mut String {
        self.bufs.entry(format!("draft {key}")).or_default()
    }

    /// A single-line edit for a parseable value. `current` is the value's
    /// textual form; when the user's text parses, `apply` is called.
    pub fn field<T: FromStr>(
        &mut self,
        ui: &mut egui::Ui,
        key: &str,
        current: String,
        width: f32,
        hint: &str,
        mut apply: impl FnMut(Option<T>),
    ) -> bool {
        let buf = self.bufs.entry(key.to_string()).or_insert_with(|| current.clone());
        let parsed_ok = buf.trim().is_empty() || buf.trim().parse::<T>().is_ok();
        let mut te = egui::TextEdit::singleline(buf).desired_width(width).hint_text(hint);
        if !parsed_ok {
            te = te.text_color(Color32::from_rgb(230, 70, 70));
        }
        let r = ui.add(te);
        let mut changed = false;
        if r.changed() {
            let t = buf.trim();
            if t.is_empty() {
                apply(None);
                changed = true;
            } else if let Ok(v) = t.parse::<T>() {
                apply(Some(v));
                changed = true;
            }
        }
        if !r.has_focus() && !r.changed() && *buf != current && (buf.trim().parse::<T>().is_ok() || buf.trim().is_empty()) {
            // keep buffer in sync with external changes
            let reparsed_same = buf.trim().is_empty() && current.is_empty();
            if !reparsed_same {
                *buf = current;
            }
        }
        changed
    }
}
