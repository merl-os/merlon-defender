use aegis_ui_kit::{VaultsView, run_standalone_tool};

fn main() {
    run_standalone_tool("Aegis Vault Manager", 1080.0, 740.0, VaultsView::new);
}
