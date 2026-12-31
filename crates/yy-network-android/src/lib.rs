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
    let edges = Edges(app.clone());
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
            // Before Android 15 NativeActivity shrinks its content rect
            // (adjustResize) when the keyboard opens. Edge-to-edge windows keep
            // the full rect, so the keyboard height is read from the insets.
            let ime = Edges(content.clone());
            a.visible_bottom = Some(Box::new(move || {
                let r = content.content_rect();
                let rect = (r.bottom > r.top).then_some(r.bottom);
                let keyboard = ime.keyboard().unwrap_or(0);
                let above = content.native_window().filter(|_| keyboard > 0).map(|w| w.height() - keyboard);
                rect.into_iter().chain(above).min().map(|b| b as f32)
            }));
            a.edge_insets = Some(Box::new(move || edges.insets()));
            Ok(Box::new(a))
        }),
    );
}

/// Window edges the system keeps for itself. NativeActivity draws under the
/// camera cutout and the gesture areas, and winit does not report them.
#[cfg(target_os = "android")]
struct Edges(winit::platform::android::activity::AndroidApp);

#[cfg(target_os = "android")]
impl Edges {
    /// Left, top, right, bottom in physical pixels; 0 where unknown.
    fn insets(&self) -> [f32; 4] {
        // separate calls: the APIs are newer (28, 29) than our minSdk
        let cutout = self.cutout().unwrap_or_default();
        let gestures = self.gestures().unwrap_or_default();
        std::array::from_fn(|i| cutout[i].max(gestures[i]) as f32)
    }

    /// Run `f` with the current `WindowInsets` (null until the window is attached).
    fn with_insets(
        &self,
        f: impl FnOnce(&mut jni::Env, jni::objects::JObject) -> jni::errors::Result<[i32; 4]>,
    ) -> jni::errors::Result<[i32; 4]> {
        // SAFETY: both pointers stay valid as long as we hold the AndroidApp
        let vm = unsafe { jni::JavaVM::from_raw(self.0.vm_as_ptr().cast()) };
        vm.attach_current_thread(|env| {
            let activity = unsafe { jni::objects::JObject::from_raw(env, self.0.activity_as_ptr().cast()) };
            let window = env.call_method(&activity, jni::jni_str!("getWindow"), jni::jni_sig!(() -> android.view.Window), &[])?.l()?;
            let view = env.call_method(&window, jni::jni_str!("getDecorView"), jni::jni_sig!(() -> android.view.View), &[])?.l()?;
            let insets = env
                .call_method(&view, jni::jni_str!("getRootWindowInsets"), jni::jni_sig!(() -> android.view.WindowInsets), &[])?
                .l()?;
            if insets.is_null() {
                return Ok([0; 4]);
            }
            f(env, insets)
        })
    }

    fn cutout(&self) -> jni::errors::Result<[i32; 4]> {
        self.with_insets(|env, insets| {
            let c = env
                .call_method(&insets, jni::jni_str!("getDisplayCutout"), jni::jni_sig!(() -> android.view.DisplayCutout), &[])?
                .l()?;
            if c.is_null() {
                return Ok([0; 4]);
            }
            Ok([
                env.call_method(&c, jni::jni_str!("getSafeInsetLeft"), jni::jni_sig!(() -> jint), &[])?.i()?,
                env.call_method(&c, jni::jni_str!("getSafeInsetTop"), jni::jni_sig!(() -> jint), &[])?.i()?,
                env.call_method(&c, jni::jni_str!("getSafeInsetRight"), jni::jni_sig!(() -> jint), &[])?.i()?,
                env.call_method(&c, jni::jni_str!("getSafeInsetBottom"), jni::jni_sig!(() -> jint), &[])?.i()?,
            ])
        })
    }

    /// Height covered by the on-screen keyboard (API 30), 0 while it is closed.
    fn keyboard(&self) -> jni::errors::Result<i32> {
        const TYPE_IME: i32 = 1 << 3; // WindowInsets.Type.ime()
        let insets = self.with_insets(|env, insets| {
            let args = [jni::objects::JValue::Int(TYPE_IME)];
            let i = env
                .call_method(&insets, jni::jni_str!("getInsets"), jni::jni_sig!((jint) -> android.graphics.Insets), &args)?
                .l()?;
            Ok([0, 0, 0, env.get_field(&i, jni::jni_str!("bottom"), jni::jni_sig!(jint))?.i()?])
        })?;
        Ok(insets[3])
    }

    fn gestures(&self) -> jni::errors::Result<[i32; 4]> {
        self.with_insets(|env, insets| {
            let g = env
                .call_method(&insets, jni::jni_str!("getSystemGestureInsets"), jni::jni_sig!(() -> android.graphics.Insets), &[])?
                .l()?;
            Ok([
                env.get_field(&g, jni::jni_str!("left"), jni::jni_sig!(jint))?.i()?,
                env.get_field(&g, jni::jni_str!("top"), jni::jni_sig!(jint))?.i()?,
                env.get_field(&g, jni::jni_str!("right"), jni::jni_sig!(jint))?.i()?,
                env.get_field(&g, jni::jni_str!("bottom"), jni::jni_sig!(jint))?.i()?,
            ])
        })
    }
}
