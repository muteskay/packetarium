//! `net-gui` — GUI front-end for the packet capture & crafting tool.
//!
//! Stage 0 scaffolding: launches an empty `eframe`/`egui` window with a
//! placeholder title. No widgets, tables, or forms yet — those arrive in
//! later stages (see `docs/mvp_plan.md`).

use eframe::egui;

fn main() -> eframe::Result<()> {
    let native_options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default().with_inner_size([900.0, 600.0]),
        ..Default::default()
    };

    eframe::run_native(
        "Packet Tool",
        native_options,
        Box::new(|_cc| Ok(Box::new(PacketToolApp::default()))),
    )
}

#[derive(Default)]
struct PacketToolApp;

impl eframe::App for PacketToolApp {
    // eframe 0.35 hands us a central `Ui` directly (no manual CentralPanel).
    fn ui(&mut self, _ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        // Intentionally empty for Stage 0 — an empty central panel.
    }
}
