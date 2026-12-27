# Boot integrity and browsers

How to take a reference of a system you trust, review what is detected, and compare before and after a migration.

## 1. Take a reference

In **Real-time protection → Boot integrity**, check the state of Secure
Boot and open **See keys**. The EFI variables are read in read-only mode, and OpenSSL is used to show the
subject, the issuer and the end of validity. Click a certificate to copy its SHA-256 fingerprint and compare it with a
known copy.

- The platform key (PK) controls the key exchange keys (KEK). The db list holds the allowed signatures, and dbx the
  revocations. The [UEFI specification](https://uefi.org/specs/UEFI/2.10/32_Secure_Boot_and_Driver_Signing.html) describes the
  role of each list.
- [Linux MOK keys](https://docs.redhat.com/en/documentation/red_hat_enterprise_linux/10/html/managing_monitoring_and_updating_the_kernel/signing-a-kernel-and-modules-for-secure-boot)
  are shown separately, from the MokListRT variable that shim exposes. An expired date and a revocation are different things.
- The summary compares the five variables with their stored fingerprints. If any is missing, it says which comparison is
  pending. A match only confirms that the observed data have not changed since that local reference.

Expand **Local reference** to see the full inventory. If you have no reference yet, press **Save reference** on a system you consider trustworthy. The file is created with 0600 permissions and is never
overwritten. The default path is `~/.local/share/aegis/boot-reference.json`; `XDG_DATA_HOME` is respected. Keep a copy
outside the computer too.

To use a separate path from the CLI:

```bash
aegisctl edr boot
aegisctl edr boot --save "$HOME/kinoite-before.json"
aegisctl edr boot --compare "$HOME/kinoite-before.json"
```

The comparison returns 0 if the data match, 2 if they changed and 1 if the file operation failed. Two unverified values may
match: review the unknown fields before trusting the result. The boot command line and the EFI variables are compared by
SHA-256. The reference also stores the boot options as text, without those that change with every version of the system. The
inventory uses the names in /proc/modules and asks for the signers that modinfo declares on disk. It does not verify the
code loaded in memory. The image origin and digest do not validate the signature of the vendor by themselves either.

## 2. Review the detection

```bash
aegisctl edr render-auditd
aegisctl edr render-tetragon
aegisctl edr status
```

The auditd rules record reads with EUID 0 in the browser folders that exist when the rules are installed, for the b64
architecture. With enough permissions, query the records with `ausearch -k aegis-edr-browser`. If you create a profile or
mount a vault later, review the rules and the mount limits. The auditd log is not imported into the Activity page
automatically.

Tetragon watches for specific files being opened in native and Flatpak profiles. Opening a file may be legitimate and does
not prove that data was read or sent. The effective UID is used when available, with the UID of the process as an
alternative. The Flatpak profile comes from the target path. The parent and the service depend on the metadata received.
Sessions with variable names are partly covered by auditd and by the scan of file descriptors.

After reviewing the templates, `aegisctl edr install-auditd` and `aegisctl edr stage-tetragon` change system rules. The
second one may restart the sensor and replaces the previous policy. Check the logs of the service and test with a
throwaway profile before turning on any blocking. The general `--enforce` flag applies to the vault and credential
selectors. To evaluate blocking a specific reader, first use
`aegisctl edr render-tetragon --block-browser-reader /path/to/executable`. The same option in `stage-tetragon` asks for a
SIGKILL of that executable when it opens a watched file, and has to be repeated when the policy is generated again. It may
cause loss of work, and does not guarantee that the first read is prevented.

## 3. Compare after the change

Bluefin Classic uses the Fedora Atomic profile for packages and kernel arguments, and the update timers of Bluefin. Dakota
keeps its bootc image profile. Check the variant, the origin of the image, NVIDIA, the keys and the services before
accepting changes.

Press **Compare**. The result first shows what needs a review, and then what a system update explains: the version,
the kernel, and the modules of a signer that was already in the reference. Fedora signs the modules of each kernel with a
new key of the same name, so a different key is only accepted if the kernel has changed too. With the default reference,
`aegis-watchd` compares when it starts and every 15 minutes, and only warns if something still needs a review. A module may
appear because you connected a device. Review the changes before archiving the reference and saving another one. The monitor
may miss transient changes. An attacker who controls the kernel or the account can tamper with these local measurements.

## 4. Browser credential shield

Open **Real-time protection → Browser credential shield → Cookies, passwords and sessions**. The initial mode is Monitor. To block, choose the
mode and tick the browsers. Check the executables in Activity and review the paths before applying. The dialog shows every
exception. Each list takes from one to eight absolute paths separated by commas. Apps that are not ticked keep the
monitoring of the base policy.

| Mode | Reader outside the list, EUID other than 0 | Reader outside the list, EUID 0 |
| --- | --- | --- |
| Monitor (Monitorizar) | Logs | Logs |
| Protect (Proteger) | Sends SIGKILL | Logs |
| Strict (Estricto) | Sends SIGKILL | Sends SIGKILL |

The exceptions of Firefox, Chromium, Chrome, Brave and LibreWolf are independent. An exception allows that exact path in the
native and Flatpak profiles of the chosen browser, even if the process has EUID 0. Tetragon compares the path seen at run
time. Paths may differ between packages, or be the same in different sandboxes. They do not prove the identity or the
signature of the app. Avoid allowing general-purpose interpreters.

The shield checks opens, including those for writing, of specific names such as `cookies.sqlite`, `Cookies`, `Login Data`,
`key4.db` and `logins.json`. The full list is `BROWSER_FILES` in `crates/aegis-core/src/edr/templates.rs`. Variable session
names, custom profiles outside the prefixes and descriptors that are already open are not covered. SIGKILL may interrupt
processes with pending work. An attacker who controls the kernel or the security service can alter the protection.

From the CLI you can see the stored mode or generate a preview. These commands apply no changes.

```bash
aegisctl edr browser-shield
aegisctl edr browser-shield --mode protect --allow firefox=/app/lib/firefox/firefox-bin
aegisctl edr browser-shield --mode strict --allow firefox=/app/lib/firefox/firefox-bin --allow chromium=/app/chromium/chrome
```

Only after checking every path, add `--apply` to a preview to replace the whole configuration. Run the CLI as a normal user. It
asks for authentication, installs the separate policy in `/etc/aegis/tetragon/aegis-browser-shield.yaml`, restarts the
sensor and checks that it has loaded. If that fails, it tries to recover the previous file and restart the service. This has
been validated with the project container and Tetragon v1.8.0. The stored mode describes the file on disk, even if the sensor
stops later.

To remove the shield and its lists, use **Monitorizar** or `aegisctl edr browser-shield --mode monitor --apply`. The general
rules, the individual blocks set in the base policy and the auditd rules are independent. Ignoring the name of a process in
the notifications does not prevent it from being blocked.

### Alerts about the browser's own accesses

In Protect and Strict, routine alerts are left out when the session user, the known path of the browser allowed in the
installed policy and a profile of that same browser all match. For example, Chromium can open its own `Cookies-journal`
without an alert. The name `chrome` alone does not grant that exception. Accesses by root, blocks, and accesses to the
profiles of another browser are never filtered.

Tetragon only remembers the last processes. When a compilation starts many, it can forget a browser that has been open for
long, and its next events come without a program or a user. Security keeps who that process was, by its number and the time
it started, in `~/.local/state/aegis/edr-readers.json`. A process that no earlier event identified still raises an alert.

An alert that repeats one that nobody has dismissed, with the same process, program and file, does not raise another notice:
the first one counts how many times it was seen, and when the last one was.

The filter is applied when alerts are prepared. Tetragon keeps the original events. The live view discards events dated
before the current boot when the boot time is known. Notifications that were already stored stay in the history.
