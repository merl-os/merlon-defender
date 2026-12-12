use aegis_ui_kit::{ServicesView, run_standalone_tool};

fn main() {
    run_standalone_tool("Aegis Services & Daemons", 1080.0, 740.0, ServicesView::new);
}
