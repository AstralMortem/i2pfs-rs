//! `i2pfs-gui`: desktop app that runs an I2PFS node.
#![cfg_attr(windows, windows_subsystem = "windows")]

use eframe::egui;

fn main() -> eframe::Result {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::from_default_env()
                .add_directive("i2pfs=info".parse().expect("static directive")),
        )
        .with_writer(std::io::stderr)
        .init();
    let rt = tokio::runtime::Runtime::new().map_err(|e| eframe::Error::AppCreation(Box::new(e)))?;
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_inner_size([900.0, 620.0])
            .with_min_inner_size([680.0, 460.0])
            .with_title("i2pfs"),
        ..Default::default()
    };
    eframe::run_native(
        "i2pfs",
        options,
        Box::new(|cc| Ok(Box::new(i2pfs::gui::view::App::new(cc, rt)))),
    )
}
