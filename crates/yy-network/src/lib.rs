//! yy-network GUI, shared by the desktop (Windows), web (WebAssembly) and
//! Android builds. The desktop binary is `main.rs`; Android starts in the
//! `yy-network-android` crate.

pub mod app;
mod canvas;
mod browser;
mod capture;
mod cloud;
mod equipment;
pub mod files;
mod inspector;
mod join;
mod iptables;
mod lab;
mod labels;
mod office;
mod route_view;
mod terminal;
mod trace_view;
mod util;

pub use app::YyApp;
#[cfg(not(target_arch = "wasm32"))]
use eframe::egui;
use netsim_core::Network;
use std::sync::{Arc, Mutex};

/// The web (WebAssembly) build: no connection to the real network.
pub const WEB: bool = cfg!(target_arch = "wasm32");
/// The Android build.
pub const ANDROID: bool = cfg!(target_os = "android");

/// This machine's address on the LAN (the one other devices use to reach
/// an external-access port bound to all interfaces). A UDP "connect" picks
/// the outgoing interface without sending anything.
pub fn local_ip() -> Option<std::net::Ipv4Addr> {
    if WEB {
        return None;
    }
    // asked every frame by the UI: look it up at most every few seconds
    type Cached = Option<(std::time::Instant, Option<std::net::Ipv4Addr>)>;
    static CACHE: Mutex<Cached> = Mutex::new(None);
    let mut c = CACHE.lock().unwrap_or_else(|e| e.into_inner());
    if let Some((t, ip)) = *c {
        if t.elapsed().as_secs() < 5 {
            return ip;
        }
    }
    let ip = probe_local_ip();
    *c = Some((std::time::Instant::now(), ip));
    ip
}

fn probe_local_ip() -> Option<std::net::Ipv4Addr> {
    let s = std::net::UdpSocket::bind("0.0.0.0:0").ok()?;
    s.connect("192.0.2.1:9").ok()?;
    match s.local_addr().ok()?.ip() {
        std::net::IpAddr::V4(a) if !a.is_unspecified() && !a.is_loopback() => Some(a),
        _ => None,
    }
}

/// State shared between the GUI and the simulation loop.
pub struct Shared {
    pub net: Network,
    pub running: bool,
    /// Simulation speed while frames are on the wire (sim seconds per real second).
    pub speed: f64,
    /// Run in real time while no frame is in flight.
    pub skip_idle: bool,
    pub bridge_on: bool,
    /// Somebody waits for a page: do not play it in slow motion.
    pub hurry: bool,
}

impl Shared {
    fn pace(&self) -> f64 {
        let speed = if self.hurry { self.speed.max(0.1) } else { self.speed };
        if self.net.pending_events() > 0 || !self.skip_idle { speed } else { speed.max(1.0) }
    }
}

pub type SharedRef = Arc<Mutex<Shared>>;

pub fn lock(s: &SharedRef) -> std::sync::MutexGuard<'_, Shared> {
    s.lock().unwrap_or_else(|e| e.into_inner())
}

/// The time of the real world in milliseconds since 1970.
fn unix_ms() -> i64 {
    #[cfg(target_arch = "wasm32")]
    return js_sys::Date::now() as i64;
    #[cfg(not(target_arch = "wasm32"))]
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_millis() as i64)
}

/// Advance the simulation by `dt` real seconds.
pub fn step_sim(s: &mut Shared, dt: f64) {
    let dt = dt.clamp(0.0, 0.25);
    s.net.set_real_time(unix_ms());
    if s.running {
        let speed = s.pace();
        let t = s.net.rt.now + (dt * 1e6 * speed).max(1.0) as u64;
        s.net.advance_to(t);
    } else {
        let t = s.net.rt.now;
        s.net.advance_to(t);
    }
}

pub fn new_shared(preset: &str) -> SharedRef {
    let mut net = netsim_core::presets::build(preset);
    net.start_dhcp_clients();
    Arc::new(Mutex::new(Shared { net, running: true, speed: 0.005, skip_idle: true, bridge_on: false, hurry: false }))
}

pub const TITLE: &str = "yy-network — ネットワーク設計 & 通信エミュレータ";

/// Run the simulation on its own thread (desktop / Android), so that it
/// keeps serving external connections while the UI is idle.
#[cfg(not(target_arch = "wasm32"))]
pub fn spawn_sim_thread(shared: SharedRef) {
    use std::thread;
    use std::time::{Duration, Instant};
    thread::Builder::new()
        .name("netsim".into())
        .spawn(move || {
            let mut last = Instant::now();
            let mut target = 0;
            let mut previous_time = 0;
            loop {
                thread::sleep(Duration::from_millis(4));
                let now = Instant::now();
                let dt = (now - last).as_secs_f64().min(0.25);
                last = now;
                let mut s = lock(&shared);
                // a lagging simulation catches up over later slices instead
                // of blocking the GUI (at most 250 ms behind)
                let sim_time = s.net.rt.now;
                s.net.set_real_time(unix_ms());
                if sim_time < previous_time || !s.running {
                    target = sim_time;
                }
                if s.running {
                    let speed = s.pace();
                    let elapsed = (dt * 1e6 * speed).max(1.0) as u64;
                    target = (target.max(sim_time) + elapsed).min(sim_time + 250 * netsim_core::MS);
                }
                s.net.advance_slice(target, Duration::from_millis(3));
                previous_time = s.net.rt.now;
            }
        })
        .expect("failed to start simulation thread");
}

/// Desktop entry point.
#[cfg(not(target_arch = "wasm32"))]
pub fn run_desktop() -> eframe::Result {
    // YYNET_PRESET=<name> opens another sample topology at start
    let preset = std::env::var("YYNET_PRESET").unwrap_or_else(|_| "nat".into());
    let shared = new_shared(&preset);
    spawn_sim_thread(shared.clone());

    let mut options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_title(TITLE)
            .with_inner_size([1500.0, 920.0])
            .with_min_inner_size([900.0, 600.0])
            .with_icon(
                eframe::icon_data::from_png_bytes(include_bytes!("../assets/yy-network.png"))
                    .expect("embedded application icon must be a valid PNG"),
            ),
        ..Default::default()
    };
    if std::env::var("YYNET_RENDERER").map(|v| v == "glow").unwrap_or(false) {
        options.renderer = eframe::Renderer::Glow;
    }
    eframe::run_native(
        "yy-network",
        options,
        Box::new(move |cc| Ok(Box::new(app::YyApp::new(cc, shared, None, &preset)))),
    )
}

/// Web entry point: fetch the Japanese font served next to the page, then
/// start egui on the `<canvas id="yy_canvas">`. The simulation advances
/// from the UI loop (there are no threads in the browser).
#[cfg(target_arch = "wasm32")]
pub fn start_web() {
    use wasm_bindgen::JsCast;
    let window = web_sys::window().expect("no window");
    let document = window.document().expect("no document");
    // ?preset=<name> opens another sample topology at start
    let search = window.location().search().unwrap_or_default();
    let preset = search
        .trim_start_matches('?')
        .split('&')
        .find_map(|kv| kv.strip_prefix("preset="))
        .filter(|p| netsim_core::presets::PRESETS.iter().any(|(k, _)| k == p))
        .unwrap_or("nat")
        .to_string();
    let _ = TITLE;
    wasm_bindgen_futures::spawn_local(async move {
        let font = fetch_bytes("fonts/BIZUDGothic-Regular.ttf").await;
        let canvas = document
            .get_element_by_id("yy_canvas")
            .expect("canvas #yy_canvas not found")
            .dyn_into::<web_sys::HtmlCanvasElement>()
            .expect("#yy_canvas is not a canvas");
        let shared = new_shared(&preset);
        let started = eframe::WebRunner::new()
            .start(
                canvas,
                eframe::WebOptions::default(),
                Box::new(move |cc| Ok(Box::new(app::YyApp::new(cc, shared, font, &preset)))),
            )
            .await;
        if let Some(loading) = document.get_element_by_id("loading") {
            match started {
                Ok(()) => loading.remove(),
                Err(e) => loading.set_inner_html(&format!("起動に失敗しました: {e:?}")),
            }
        }
    });
}

/// GET a file relative to the page.
#[cfg(target_arch = "wasm32")]
async fn fetch_bytes(url: &str) -> Option<Vec<u8>> {
    use wasm_bindgen::JsCast;
    let window = web_sys::window()?;
    let resp = wasm_bindgen_futures::JsFuture::from(window.fetch_with_str(url)).await.ok()?;
    let resp: web_sys::Response = resp.dyn_into().ok()?;
    if !resp.ok() {
        return None;
    }
    let buf = wasm_bindgen_futures::JsFuture::from(resp.array_buffer().ok()?).await.ok()?;
    Some(js_sys::Uint8Array::new(&buf).to_vec())
}
