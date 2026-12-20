//! Native egui desktop interface.

mod app;
mod clipboard;
mod theme;
mod views;
mod widgets;
mod worker;

use std::sync::Arc;

use eframe::egui;

/// Starts the DigCastle desktop application. Must be called from the main thread.
pub fn run_gui() -> eframe::Result<()> {
    let icon = eframe::icon_data::from_png_bytes(include_bytes!("../../assets/icon.png"))
        .ok()
        .map(Arc::new);

    let mut viewport = egui::ViewportBuilder::default()
        .with_title("DigCastle — Post-Kuantum Kasa")
        .with_inner_size([1220.0, 840.0])
        .with_min_inner_size([1060.0, 760.0]);
    if let Some(icon) = icon {
        viewport = viewport.with_icon(icon);
    }

    let options = eframe::NativeOptions {
        viewport,
        ..Default::default()
    };

    eframe::run_native(
        "DigCastle",
        options,
        Box::new(|cc| Ok(Box::new(app::DigCastleApp::new(cc)))),
    )
}

/// Displays a startup error where the user will actually see it.
pub fn show_fatal_error(message: &str) {
    #[cfg(target_os = "windows")]
    {
        use windows_sys::Win32::UI::WindowsAndMessaging::{MessageBoxW, MB_ICONERROR, MB_OK};
        let title: Vec<u16> = "DigCastle"
            .encode_utf16()
            .chain(std::iter::once(0))
            .collect();
        let text: Vec<u16> = message.encode_utf16().chain(std::iter::once(0)).collect();
        // SAFETY: both buffers are NUL-terminated and alive for the call; null
        // owner makes this an application-modal message box.
        unsafe {
            MessageBoxW(
                std::ptr::null_mut(),
                text.as_ptr(),
                title.as_ptr(),
                MB_OK | MB_ICONERROR,
            );
        }
    }
    #[cfg(not(target_os = "windows"))]
    {
        eprintln!("{message}");
    }
}
