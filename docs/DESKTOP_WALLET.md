# Opening vaults with the desktop keyring

The app is in Spanish for now; its labels are given as they appear, with the English meaning in brackets.

In **Bóvedas → Cartera y acceso** (Vaults → Wallet and access), set up your wallet if you have none yet. Press **Vincular** (Link)
and enter the master key in the local window. The key is verified before it is stored in the default collection of the Secret
Service. Other apps allowed to read that collection could access the key.

When a linked vault is opened, the keyring is queried if the local graphical session is active and unlocked. Both logind and
the screen locking service must confirm that state. If the keyring is locked, the check fails or the key has changed, you can
still open the vault by hand. A password given explicitly in the CLI takes priority.

By default each vault is opened on demand. To open some of them when you return to the desktop, expand **Abrir al desbloquear la
sesión** (Open when the session is unlocked) and turn on the ones you need. The choice is stored in
`~/.config/vault-autolock.json`, without keys. Unlinking the wallet deletes that choice.

`aegis-watchd` listens for the screen being unlocked in KDE. No vaults are opened when the monitor starts or when you sign in.
Those it opens stay open even if the monitor is restarted or updated. If you close one by hand, it stays closed until the next
unlock. Automatic mounting needs a gocryptfs vault registered by Merlon Defender, with the location Plasma expects and an empty
target. If the keyring is locked or the target is in use, the monitor skips it and shows a notice without asking for
passwords.

Locking the screen does not force apps in use to unmount. The auto-close of mounted vaults follows its own settings. Permanent
decryption and changing the password still need your confirmation.

## Recovering the vault keys

In **Bóvedas → Cartera y acceso → Recuperación de la cartera** (Vaults → Wallet and access → Wallet recovery), choose **Crear
copia** (Create backup). Choose a new file on another device and confirm a password other than the master key. Store them
separately. Use **Comprobar** (Verify) to check that you can open the backup and read its keys. Renew it whenever you add or
change keys.

The backup holds the keys of the wallet. Also keep the encrypted folders of the closed vaults, including their
`gocryptfs.conf` file, and the configuration of the mount points. Verifying the wallet does not open each vault or verify the
data. An old backup may hold a previous key of a vault that was created again with the same name.

To recover access, choose **Restaurar** (Restore), open the backup with its password and confirm a new master key. If there is
already a wallet, you are asked before it is replaced, and the previous encrypted file is kept in
`~/.local/share/aegis/keyrings/v1/`. The replacement is rejected if the backup lacks any identifier in the local index. Check the
vaults before removing the previous wallet. If you had linked the wallet to the desktop, unlink it and link it again.

The same actions are available in the terminal.

```sh
aegisctl wallet export /path/to/wallet-backup.keyring
aegisctl wallet verify /path/to/wallet-backup.keyring
aegisctl wallet restore /path/to/wallet-backup.keyring
```

To replace an existing wallet, add `--replace` to `restore`. For automation, `--password-stdin` reads one line per password. The
export reads the master key, the recovery password and its repetition. The verification only reads the recovery password. The
restoration reads that password and then the new master key twice. Spaces count. Avoid writing secrets as arguments or in the
shell history.
