use aegis_ui_kit::{FirmwareView, run_standalone_tool};

fn main() {
    run_standalone_tool("Aegis BIOS & Firmware (HSI)", 1020.0, 700.0, FirmwareView::new);
}
