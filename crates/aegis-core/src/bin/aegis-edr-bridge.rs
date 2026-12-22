//! Root systemd socket service with no CLI or user configuration.
use aegis_core::edr::bridge::{BRIDGE_CONFIG_PATH, BRIDGE_SOCKET_PATH, serve_bridge};
use std::path::Path;
fn main() -> std::io::Result<()> {
    serve_bridge(Path::new(BRIDGE_CONFIG_PATH), Path::new(BRIDGE_SOCKET_PATH))
}
