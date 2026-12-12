use aegis_ui_kit::{EdrView, run_standalone_tool};

fn main() {
    run_standalone_tool(
        "Aegis EDR & Threat Monitor",
        1060.0,
        800.0,
        EdrView::new,
    );
}
