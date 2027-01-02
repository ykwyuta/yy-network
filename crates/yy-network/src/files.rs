//! Opening and saving files: native file dialogs on the desktop, the
//! browser's file picker and downloads in the web version, and the app's
//! own storage folder on Android (no system file dialog there).

use std::path::PathBuf;

/// A file that was read: (name shown to the user, path on the desktop, text).
pub type Opened = Result<(String, Option<PathBuf>, String), String>;

#[derive(Default)]
pub struct FileIo {
    #[cfg(target_arch = "wasm32")]
    pending: std::rc::Rc<std::cell::RefCell<Option<Opened>>>,
    /// Android: folder for saved networks and captures.
    pub data_dir: Option<PathBuf>,
    /// Android: the file list shown by "open".
    browse: Option<Vec<PathBuf>>,
    /// The file being opened is a lab snapshot, not a network.
    pub opening_snapshot: bool,
}

impl FileIo {
    /// Let the user pick a network (.json). The desktop returns the result at
    /// once; the web version delivers it later through [`FileIo::poll`].
    #[cfg(not(any(target_arch = "wasm32", target_os = "android")))]
    pub fn open_json(&mut self) -> Option<Opened> {
        let p = rfd::FileDialog::new().add_filter("yy-network", &["json"]).pick_file()?;
        Some(std::fs::read_to_string(&p).map(|t| (p.display().to_string(), Some(p), t)).map_err(|e| e.to_string()))
    }

    #[cfg(target_arch = "wasm32")]
    pub fn open_json(&mut self) -> Option<Opened> {
        let slot = self.pending.clone();
        wasm_bindgen_futures::spawn_local(async move {
            if let Some(f) = rfd::AsyncFileDialog::new().add_filter("yy-network", &["json"]).pick_file().await {
                let name = f.file_name();
                let bytes = f.read().await;
                *slot.borrow_mut() =
                    Some(String::from_utf8(bytes).map(|t| (name, None, t)).map_err(|_| "UTF-8 のテキストではありません".into()));
            }
        });
        None
    }

    /// Android: list the saved networks; the choice is made in [`FileIo::ui`].
    #[cfg(target_os = "android")]
    pub fn open_json(&mut self) -> Option<Opened> {
        let dir = self.data_dir.clone()?;
        let mut v: Vec<PathBuf> = std::fs::read_dir(&dir)
            .map(|rd| rd.filter_map(|e| e.ok().map(|e| e.path())).filter(|p| p.extension().is_some_and(|x| x == "json")).collect())
            .unwrap_or_default();
        v.sort();
        self.browse = Some(v);
        None
    }

    /// Close the Android file list; true if it was open.
    pub fn close_picker(&mut self) -> bool {
        self.opening_snapshot = false;
        self.browse.take().is_some()
    }

    /// Show pending file UI (Android picker) and return a file that has
    /// been read since the last frame (web / Android).
    pub fn ui(&mut self, ctx: &eframe::egui::Context) -> Option<Opened> {
        #[cfg(target_arch = "wasm32")]
        {
            let _ = ctx;
            return self.pending.borrow_mut().take();
        }
        #[allow(unreachable_code)]
        {
            let list = self.browse.as_ref()?;
            let mut chosen = None;
            let mut open = true;
            let title = if self.opening_snapshot { "スナップショットを開く" } else { "ネットワークを開く" };
            crate::util::phone_window(eframe::egui::Window::new(title), ctx).collapsible(false).open(&mut open).show(ctx, |ui| {
                if let Some(d) = &self.data_dir {
                    ui.label(eframe::egui::RichText::new(format!("保存先: {}", d.display())).small().weak());
                }
                if list.is_empty() {
                    ui.label("保存されたファイルはまだありません。");
                }
                for p in list {
                    let name = p.file_name().map(|n| n.to_string_lossy().to_string()).unwrap_or_default();
                    if ui.button(&name).clicked() {
                        chosen = Some(p.clone());
                    }
                }
            });
            if !open {
                self.browse = None;
            }
            let p = chosen?;
            self.browse = None;
            Some(std::fs::read_to_string(&p).map(|t| (p.display().to_string(), Some(p), t)).map_err(|e| e.to_string()))
        }
    }

    /// Save `bytes`. Desktop: to `path` unless `ask` or no path yet, else
    /// through a save dialog. Web: offered as a download named `name`.
    /// Returns (where it went, the path to remember) or None if cancelled.
    #[cfg(not(any(target_arch = "wasm32", target_os = "android")))]
    pub fn save(
        &mut self,
        name: &str,
        filter: (&str, &str),
        bytes: &[u8],
        path: Option<PathBuf>,
        ask: bool,
    ) -> Option<Result<(String, Option<PathBuf>), String>> {
        let p = match path {
            Some(p) if !ask => p,
            _ => rfd::FileDialog::new().add_filter(filter.0, &[filter.1]).set_file_name(name).save_file()?,
        };
        Some(std::fs::write(&p, bytes).map(|_| (p.display().to_string(), Some(p))).map_err(|e| e.to_string()))
    }

    /// Android: into the app's storage folder; "save as" picks a new name.
    #[cfg(target_os = "android")]
    pub fn save(
        &mut self,
        name: &str,
        _filter: (&str, &str),
        bytes: &[u8],
        path: Option<PathBuf>,
        ask: bool,
    ) -> Option<Result<(String, Option<PathBuf>), String>> {
        let Some(dir) = self.data_dir.clone() else { return Some(Err("保存先フォルダがありません".into())) };
        let p = match path {
            Some(p) if !ask => p,
            _ => {
                let (stem, ext) = name.rsplit_once('.').unwrap_or((name, ""));
                let mut p = dir.join(name);
                let mut k = 2;
                while ask && p.exists() {
                    p = dir.join(format!("{stem}-{k}.{ext}"));
                    k += 1;
                }
                p
            }
        };
        Some(std::fs::write(&p, bytes).map(|_| (p.display().to_string(), Some(p))).map_err(|e| e.to_string()))
    }

    #[cfg(target_arch = "wasm32")]
    pub fn save(
        &mut self,
        name: &str,
        _filter: (&str, &str),
        bytes: &[u8],
        _path: Option<PathBuf>,
        _ask: bool,
    ) -> Option<Result<(String, Option<PathBuf>), String>> {
        Some(download(name, bytes).map(|_| (format!("{name} (ダウンロード)"), None)))
    }
}

/// Offer `bytes` to the browser as a file download.
#[cfg(target_arch = "wasm32")]
fn download(name: &str, bytes: &[u8]) -> Result<(), String> {
    use wasm_bindgen::JsCast;
    let err = |e: wasm_bindgen::JsValue| format!("{e:?}");
    let window = web_sys::window().ok_or("no window")?;
    let document = window.document().ok_or("no document")?;
    let parts = js_sys::Array::new();
    parts.push(&js_sys::Uint8Array::from(bytes));
    let opts = web_sys::BlobPropertyBag::new();
    opts.set_type("application/octet-stream");
    let blob = web_sys::Blob::new_with_u8_array_sequence_and_options(&parts, &opts).map_err(err)?;
    let url = web_sys::Url::create_object_url_with_blob(&blob).map_err(err)?;
    let a = document.create_element("a").map_err(err)?.dyn_into::<web_sys::HtmlAnchorElement>().map_err(|_| "anchor")?;
    a.set_href(&url);
    a.set_download(name);
    a.click();
    Ok(())
}
