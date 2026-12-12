use aegis_ui_kit::{DnsView, run_standalone_tool};

fn main() {
    run_standalone_tool("Aegis DNS & Blocky", 1040.0, 780.0, DnsView::new);
}
