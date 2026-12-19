#![cfg_attr(all(windows, not(debug_assertions)), windows_subsystem = "windows")]

mod app;
mod canvas;
mod inspector;
mod trace_view;
mod util;

use eframe::egui;
use netsim_core::Network;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

/// State shared between the GUI thread and the simulation thread.
pub struct Shared {
    pub net: Network,
    pub running: bool,
    /// Simulation speed while frames are on the wire (sim seconds per real second).
    pub speed: f64,
    /// Run in real time while no frame is in flight.
    pub skip_idle: bool,
    pub bridge_on: bool,
}

pub type SharedRef = Arc<Mutex<Shared>>;

pub fn lock(s: &SharedRef) -> std::sync::MutexGuard<'_, Shared> {
    s.lock().unwrap_or_else(|e| e.into_inner())
}

fn spawn_sim_thread(shared: SharedRef) {
    thread::Builder::new()
        .name("netsim".into())
        .spawn(move || {
            let mut last = Instant::now();
            loop {
                thread::sleep(Duration::from_millis(4));
                let now = Instant::now();
                let dt = (now - last).as_secs_f64().min(0.25);
                last = now;
                let mut s = lock(&shared);
                if s.running {
                    let busy = s.net.pending_events() > 0;
                    let speed = if busy || !s.skip_idle { s.speed } else { s.speed.max(1.0) };
                    let t = s.net.rt.now + (dt * 1e6 * speed).max(1.0) as u64;
                    s.net.advance_to(t);
                } else {
                    let t = s.net.rt.now;
                    s.net.advance_to(t);
                }
            }
        })
        .expect("failed to start simulation thread");
}

fn main() -> eframe::Result {
    // YYNET_PRESET=<name> opens another sample topology at start
    let preset = std::env::var("YYNET_PRESET").unwrap_or_else(|_| "nat".into());
    let mut net = netsim_core::presets::build(&preset);
    net.start_dhcp_clients();
    let shared = Arc::new(Mutex::new(Shared {
        net,
        running: true,
        speed: 0.005,
        skip_idle: true,
        bridge_on: false,
    }));
    spawn_sim_thread(shared.clone());

    let mut options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_title("yy-network — ネットワーク設計 & 通信エミュレータ")
            .with_inner_size([1500.0, 920.0])
            .with_min_inner_size([900.0, 600.0]),
        ..Default::default()
    };
    if std::env::var("YYNET_RENDERER").map(|v| v == "glow").unwrap_or(false) {
        options.renderer = eframe::Renderer::Glow;
    }
    eframe::run_native(
        "yy-network",
        options,
        Box::new(move |cc| Ok(Box::new(app::YyApp::new(cc, shared)))),
    )
}
