# Local history and undo

The Activity section shows the last ten recorded operations. In the terminal you can see the last 30, or choose a limit of up
to 200.

```bash
aegisctl history
aegisctl history --limit 10 --json
```

The history holds the actions of the window that return an operation result, the quick actions of the CLI, and the supported operations of
DNS, VPN, OpenSnitch, services, EDR, wallet, vaults and privacy. It does not cover every change to the system, the installer, or
changes made outside Security.

Each entry holds the UTC time, the origin, the category and the result. The file is stored with 0600 permissions in
`$XDG_STATE_HOME/aegis/history.json` or, by default, in `~/.local/state/aegis/history.json`. If writing fails, there is a warning
on standard error and the result of the operation is kept.

## Undoing a timer change

`aegisctl privacy undo` reverts the last effective change made with `aegisctl privacy clipboard` or
`aegisctl privacy bluetooth-auto-off`. The two timers share a single level of undo.

The private copy `~/.config/aegis/privacy.undo.json` holds the previous and the applied text of `privacy.toml`, including
comments and additional fields. It is separate from the history. If the current file differs from the applied one, the
restoration is stopped. If the file did not exist before, undoing removes it. After restoring, the copy is deleted. This does
not recover the contents of the clipboard or change whether Bluetooth is on.
