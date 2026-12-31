//! Android entry point. `android.app.NativeActivity` loads this library and
//! calls `android_main`; everything else is the shared yy-network GUI.
//!
//! Unlike the web version, Android can open real sockets: the "外部接続"
//! bridge works, so a browser on the phone (http://localhost:<port>/) or on
//! another device on the same Wi-Fi (bind to all interfaces) can reach the
//! servers inside the emulated network.

#[cfg(target_os = "android")]
#[no_mangle]
fn android_main(app: winit::platform::android::activity::AndroidApp) {
    // saved networks and pcap captures go to the app's external files
    // folder (visible over USB as Android/data/<package>/files)
    let data_dir = app.external_data_path().or_else(|| app.internal_data_path());
    if let Some(d) = &data_dir {
        let _ = std::fs::create_dir_all(d);
    }
    let preset = "nat";
    let shared = yy_network::new_shared(preset);
    yy_network::spawn_sim_thread(shared.clone());
    let kb = app.clone();
    let content = app.clone();
    let options = eframe::NativeOptions { android_app: Some(app), renderer: eframe::Renderer::Glow, ..Default::default() };
    let _ = eframe::run_native(
        "yy-network",
        options,
        Box::new(move |cc| {
            let mut a = yy_network::YyApp::new(cc, shared, None, preset);
            a.files.data_dir = data_dir;
            a.soft_keyboard = Some(Box::new(move |show| {
                if show {
                    kb.show_soft_input(true);
                } else {
                    kb.hide_soft_input(true);
                }
            }));
            // NativeActivity shrinks its content rect (adjustResize) when the
            // keyboard opens, but winit keeps the full window size
            a.visible_bottom = Some(Box::new(move || {
                let r = content.content_rect();
                (r.bottom > r.top).then_some(r.bottom as f32)
            }));
            Ok(Box::new(a))
        }),
    );
}
