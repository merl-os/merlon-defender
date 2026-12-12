use aegis_ui_kit::{VpnView, run_standalone_tool};

fn main() {
    run_standalone_tool(
        "Aegis VPN & Exceptions",
        1040.0,
        780.0,
        VpnView::new,
    );
}
