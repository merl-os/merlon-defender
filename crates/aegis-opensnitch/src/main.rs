use aegis_ui_kit::{OpenSnitchView, run_standalone_tool};

fn main() {
    run_standalone_tool(
        "Aegis OpenSnitch Firewall",
        1060.0,
        800.0,
        OpenSnitchView::new,
    );
}
