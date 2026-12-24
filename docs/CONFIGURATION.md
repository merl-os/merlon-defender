# Configuration

Merlon Defender starts with its default values and then applies `/etc/aegis/aegis.toml` and `~/.config/aegis/aegis.toml`, in that
order. Both are optional. Each key replaces the value of the previous layer. Lists are replaced whole, and an empty list
removes the inherited items.

To change only the displayed name and keep the other settings of the distribution, add this line to the user file.

```toml
distro_name = "My desktop"
```

[The example file](../aegis.toml.example) shows the usual options. Copying it whole replaces every field it contains.

## Checking the configuration

```bash
aegisctl config check
aegisctl config check --json
```

The command reads both files without changing them. It returns 0 if it finds nothing wrong and 1 if there is any
diagnostic. The JSON output holds `applied`, with the paths that were applied, and `diagnostics`, with paths and messages. The
values of the settings are left out.

- An unknown key gives a warning. The other valid keys are applied.
- If reading fails, the TOML is not valid, or a field has the wrong type or range, that file is skipped and the next
  layer is used.
- `refresh_interval_secs` must be positive and `warp_endpoint_port` must be between 1 and 65535. `distro_name`,
  `warp_interface` and, if given, `vault_monitor_json` must contain something other than spaces.
- `vault_mount_clean_builtin` (`true` by default) allows the safe removal of known files left by desktop integrations, such as
  KDE's `plasma-browser-integration`, when they are the only thing in a closed Flatpak mount point. Add your own rules
  with `[[vault_mount_ignore_rules]]` blocks (`app_ids`, `relative_path`, `content_markers`, and `max_bytes` between 1 and
  1048576). If there is any unrecognised file or a symbolic link, the recovery dialog is kept and nothing is deleted.

The check validates the local files. It does not check that services or the given resources are available. The GTK app
shows a notice when its window opens if there is anything wrong. Restart the app after fixing it.
