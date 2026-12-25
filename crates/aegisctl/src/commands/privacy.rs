use crate::output::{BOLD, RESET};
use aegis_core::history::{self, Operation, Origin};
use aegis_core::privacy::recovery::{self, Change};
use aegis_core::{
    l10n::{tr, trc},
    trf,
};
use clap::Subcommand;
use std::process::ExitCode;

#[derive(Subcommand)]
pub(crate) enum PrivacyCommands {
    /// Undo the last CLI change to the clipboard or Bluetooth timer
    Undo,
    /// Show clipboard auto-clear and Bluetooth on-demand / auto-off settings and live state
    Status {
        #[arg(long)]
        json: bool,
    },
    /// Set clipboard auto-clear timeout in seconds (e.g. 30; 0 disables)
    Clipboard { seconds: u64 },
    /// Immediately wipe clipboard contents and KDE Klipper history
    ClearClipboard,
    /// Power Bluetooth on or off on demand (`on` | `off`)
    Bluetooth { state: String },
    /// Automatically power off Bluetooth after N minutes with 0 connected devices (0 disables)
    BluetoothAutoOff { minutes: u64 },
}

pub(super) fn privacy(action: PrivacyCommands) -> ExitCode {
    use aegis_core::privacy;
    match action {
        PrivacyCommands::Undo => match change_timer(Change::Undo) {
            Ok(()) => {
                println!("{}", tr("Privacy preferences restored."));
                ExitCode::SUCCESS
            }
            Err(err) => {
                eprintln!("{err}");
                ExitCode::FAILURE
            }
        },
        PrivacyCommands::Status { json } => {
            let st = privacy::inspect_privacy_status();
            if json {
                println!("{}", serde_json::to_string_pretty(&st).unwrap());
                return ExitCode::SUCCESS;
            }
            println!(
                "{BOLD}{}{RESET}",
                trf!("Privacy and hygiene ({path})", path = st.config_path)
            );
            println!(
                "  {:<26} : {}",
                tr("Clipboard clearing"),
                if st.config.clipboard_autoclear_secs > 0 {
                    trf!(
                        "ON every {seconds} s (Klipper: {state})",
                        seconds = st.config.clipboard_autoclear_secs,
                        state = if st.klipper_available {
                            tr("available")
                        } else {
                            tr("not found")
                        }
                    )
                } else {
                    tr("Off (use `aegisctl privacy clipboard 30`)").into()
                }
            );
            println!(
                "  {:<26} : {}",
                tr("Bluetooth on demand"),
                if !st.bluetooth.available {
                    tr("No adapter found").into()
                } else if st.bluetooth.powered {
                    trf!(
                        "ON (connected: {devices})",
                        devices = if st.bluetooth.connected_devices.is_empty() {
                            trc("devices", "none").into()
                        } else {
                            st.bluetooth.connected_devices.join(", ")
                        }
                    )
                } else {
                    tr("OFF").into()
                }
            );
            println!(
                "  {:<26} : {}",
                tr("Bluetooth auto-off"),
                if st.config.bluetooth_auto_off_mins > 0 {
                    trf!(
                        "ON after {minutes} min without devices",
                        minutes = st.config.bluetooth_auto_off_mins
                    )
                } else {
                    tr("Off (use `aegisctl privacy bluetooth-auto-off 10`)").into()
                }
            );
            ExitCode::SUCCESS
        }
        PrivacyCommands::Clipboard { seconds } => match change_timer(Change::Clipboard(seconds)) {
            Ok(()) => {
                if seconds > 0 {
                    println!(
                        "\x1b[32m[OK]\x1b[0m {}",
                        trf!(
                            "The clipboard is cleared after {seconds} s (managed by aegis-watchd).",
                            seconds
                        )
                    );
                } else {
                    println!(
                        "\x1b[32m[OK]\x1b[0m {}",
                        tr("Automatic clearing of the clipboard turned off.")
                    );
                }
                ExitCode::SUCCESS
            }
            Err(e) => {
                eprintln!("\x1b[31m[ERR]\x1b[0m {e}");
                ExitCode::from(1)
            }
        },
        PrivacyCommands::ClearClipboard => {
            let out = privacy::clear_clipboard_now();
            aegis_core::history::record_outcome(aegis_core::history::Origin::Cli, &out);
            if out.success {
                println!("\x1b[32m[OK]\x1b[0m {}", out.message);
                ExitCode::SUCCESS
            } else {
                eprintln!("\x1b[31m[ERR]\x1b[0m {}", out.message);
                ExitCode::from(1)
            }
        }
        PrivacyCommands::Bluetooth { state } => {
            let on = match state.to_lowercase().as_str() {
                "on" | "enable" | "true" | "1" => true,
                "off" | "disable" | "false" | "0" => false,
                _ => {
                    eprintln!(
                        "{}",
                        trf!("Invalid state `{state}` (use `on` or `off`).", state)
                    );
                    return ExitCode::from(1);
                }
            };
            let out = privacy::set_bluetooth_power(on);
            aegis_core::history::record_outcome(aegis_core::history::Origin::Cli, &out);
            if out.success {
                println!("\x1b[32m[OK]\x1b[0m {}", out.message);
                ExitCode::SUCCESS
            } else {
                eprintln!("\x1b[31m[ERR]\x1b[0m {}", out.message);
                ExitCode::from(1)
            }
        }
        PrivacyCommands::BluetoothAutoOff { minutes } => {
            match change_timer(Change::Bluetooth(minutes)) {
                Ok(()) => {
                    if minutes > 0 {
                        println!(
                            "\x1b[32m[OK]\x1b[0m {}",
                            trf!(
                                "Bluetooth turns off after {minutes} min without devices.",
                                minutes
                            )
                        );
                    } else {
                        println!(
                            "\x1b[32m[OK]\x1b[0m {}",
                            tr("Automatic turning off of Bluetooth disabled.")
                        );
                    }
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("\x1b[31m[ERR]\x1b[0m {e}");
                    ExitCode::from(1)
                }
            }
        }
    }
}

fn change_timer(change: Change) -> anyhow::Result<()> {
    let result = recovery::apply(change);
    let operation = match change {
        Change::Undo => Operation::PrivacyRestore,
        _ => Operation::Privacy,
    };
    history::record(Origin::Cli, operation, result.is_ok());
    result
}
