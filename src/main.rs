//! Ping Tool: find live hosts on a subnet, then SSH to them or open their web page.
//!
//! Windows and Linux. Pings through the Windows ICMP API (IcmpSendEcho) or a Linux
//! unprivileged ICMP socket, so no admin rights are needed, and checks a few TCP ports.

#![cfg_attr(windows, windows_subsystem = "windows")] // no console window

mod app;
mod net;
mod platform;

fn main() -> eframe::Result {
    let options = eframe::NativeOptions {
        viewport: eframe::egui::ViewportBuilder::default()
            .with_title(app::APP_NAME)
            .with_app_id("pingtool")
            .with_inner_size([720.0, 480.0])
            .with_min_inner_size([560.0, 300.0]),
        ..Default::default()
    };
    eframe::run_native(app::APP_NAME, options, Box::new(|cc| Ok(Box::new(app::App::new(cc)))))
}
