//! Opening and saving files: native file dialogs on the desktop, the
//! browser's file picker and downloads in the web version.

use std::path::PathBuf;

/// A file that was read: (name shown to the user, path on the desktop, text).
pub type Opened = Result<(String, Option<PathBuf>, String), String>;

#[derive(Default)]
pub struct FileIo {
    #[cfg(target_arch = "wasm32")]
    pending: std::rc::Rc<std::cell::RefCell<Option<Opened>>>,
}

impl FileIo {
    /// Let the user pick a network (.json). The desktop returns the result at
    /// once; the web version delivers it later through [`FileIo::poll`].
    #[cfg(not(target_arch = "wasm32"))]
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

    /// A file picked earlier has been read (web version).
    pub fn poll(&mut self) -> Option<Opened> {
        #[cfg(target_arch = "wasm32")]
        {
            return self.pending.borrow_mut().take();
        }
        #[allow(unreachable_code)]
        None
    }

    /// Save `bytes`. Desktop: to `path` unless `ask` or no path yet, else
    /// through a save dialog. Web: offered as a download named `name`.
    /// Returns (where it went, the path to remember) or None if cancelled.
    #[cfg(not(target_arch = "wasm32"))]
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
