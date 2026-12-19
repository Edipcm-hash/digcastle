//! DigCastle desktop application. The console sibling is `digcastle-cli`.
#![cfg_attr(windows, windows_subsystem = "windows")]

fn main() {
    if let Err(error) = digcastle::ui::run_gui() {
        digcastle::ui::show_fatal_error(&format!(
            "DigCastle başlatılamadı.\n\n{error}\n\nGrafik sürücülerinizi güncellemeyi veya uygulamayı komut satırından çalıştırmayı deneyin."
        ));
        std::process::exit(1);
    }
}
