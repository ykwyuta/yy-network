#![cfg_attr(all(windows, not(debug_assertions)), windows_subsystem = "windows")]

#[cfg(not(target_arch = "wasm32"))]
fn main() -> eframe::Result {
    yy_network::run_desktop()
}

#[cfg(target_arch = "wasm32")]
fn main() {
    yy_network::start_web();
}
