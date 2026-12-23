# Aegis — Hoja de Ruta de Seguridad, Integración Upstream y Distribución Propia

> Plan maestro actualizado bajo dos principios rectores:
> 1. **Upstream-First (no reinventar la rueda):** delegar la fontanería de bajo nivel en herramientas estándar auditadas de Linux y `systemd` (`homectl`, `systemd-creds`, `systemd-run`, `run0`, `Landlock`, `USBGuard`, `bootc`, `cosign`, `Tetragon`).
> 2. **Frictionless by Design:** que la seguridad avanzada funcione de forma transparente en el escritorio (menús contextuales en Dolphin, notificaciones en 1 clic, desbloqueo TPM2 + PIN, cero fatiga de popups).

---

## 1. Posicionamiento frente al Estado del Arte

| Capacidad | **Aegis + Kinoite (actual)** | **secureblue** | **Qubes OS** | **Spectrum OS** | **Kicksecure** |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **SO Inmutable / Atómico** | Sí (OSTree / bootc) | Sí (OCI firmado `cosign`) | Por templates VM | Sí (Nix + squashfs) | No (Debian) |
| **Aislamiento de apps** | Flatpak + Bubblewrap + SELinux | Flatpak endurecido + SELinux | VMs Xen completas | MicroVMs KVM + Wayland | AppArmor / usuarios |
| **Cifrado por app en reposo + autocierre** | **Sí (`gocryptfs` + `oo7` + `vault-autolockd`)** | No (solo LUKS global) | Separación de discos por VM | Por VM | No (solo LUKS) |
| **Firewall de salida por aplicación** | **Sí (OpenSnitch modo `deny`)** | No (solo `firewalld` `drop` entrada) | Por VM (`sys-firewall`) | Por VM | Limitado |
| **VPN global + split-tunnel + DoH/Adblock** | **Sí (WARP + `vpnbypass.slice` + Blocky)** | Unbound DoT/DNSSEC | Via `sys-vpn` por VM | Manual | Tor por defecto |
| **EDR por capas + FIM + Tetragon** | **Sí (7 reglas + FIM + `auditd` + Tetragon)** | No | No | No | No |
| **Hardening de memoria & SUID** | Estándar (`glibc` + `sudo`) | **`hardened_malloc` + `run0` (sin SUID)** | Depende de la VM | Estándar | Parcial |
| **NVIDIA / Gaming (Steam + Proton) / UX** | **Nativo, sin pérdidas** | Requiere relajar defensas | Muy limitado | Experimental | Limitado |
| **Centro de Control gráfico modular** | **Sí (GTK4/Libadwaita + CLI)** | Solo CLI (`ujust`) | Qube Manager | Mínimo | Ninguno |

---

## 2. Mapa Upstream-First: Qué delegar vs. Qué aporta Aegis

| Capa / Problema | Herramienta upstream nativa | Valor añadido de **Aegis** (*frictionless*) |
| :--- | :--- | :--- |
| **Cifrado de `$HOME` + borrado de clave al suspender** | **`homectl` (`systemd-homed`)** + **`systemd-cryptenroll`** | Integración limpia con SELinux en la distro `bootc`, gestión visual de TPM2 + PIN, FIDO2 y claves de recuperación. |
| **Protección de la Master Key (`oo7`) con TPM2 + PIN** | **`systemd-creds`** (`--with-key=tpm2`) + **`oo7`** | `aegis-vaultd` custodia el keyring en `/var/lib/aegis/` (`root:root 0600`), desbloquea con **TPM2 + PIN** (y biometría opcional si hay hardware) y caché temporal en memoria `mlock`. |
| **Apertura privada de Flatpak** | **Mount namespaces** y **gocryptfs** | [Abrir en privado](PRIVATE_VAULTS.md) mantiene el montaje fuera del escritorio durante ese arranque. La opción es experimental y los lanzadores ordinarios siguen usando el montaje compartido. |
| **Aislamiento de apps de escritorio** | **Flatpak** + **Bubblewrap (`bwrap`)** + **XDG Portals** | Endurecimiento automático, sugerencias en 1 clic y bóvedas directas sin symlinks. |
| **Aislamiento de CLIs / descargas** | **Linux Landlock LSM** + **`systemd-run`** (`ProtectHome=`, `PrivateNetwork=`) | **`aegis-run`** con perfiles listos (`strict`, `dev`, `media`), diagnóstico `--audit` y **menús contextuales en KDE Dolphin**. |
| **Entorno de desarrollo aislado** | **Podman** / **Devcontainer** (`--cap-drop=ALL`, sin `$HOME`) | Plantillas listas (`.devcontainer/` + `scripts/dev-container.sh`) con modo `--offline` (`--network=none`) y `ssh-agent` con confirmación. |
| **Elevación sin SUID** | **`run0`** (`systemd`) | Reemplazar `pkexec`/`sudo` en las acciones administrativas de Aegis y retirar bits SUID en la imagen `bootc`. |
| **Protección USB / BadUSB** | **`USBGuard`** | Notificaciones interactivas (*Permitir esta vez / Confiar siempre / Bloquear*) y vista en el Centro de Control. |
| **EDR y auditoría del kernel** | **`auditd`** + **Cilium Tetragon (eBPF)** | Correlación inteligente en `aegis-watchd`, reglas `AEGIS-EDR-001..007`, FIM en `$HOME` y contención en 1 clic. |
| **Memoria y SO inmutable firmado** | **`hardened_malloc`** + **`bootc` / OCI** + **`cosign`** + **`fwupd`** | Imagen propia firmada criptográficamente, exclusión automática de `hardened_malloc` para juegos/Proton y panel de firmware. |

### Nota arquitectónica sobre `homectl` (`systemd-homed`) y el Punto 1
* **`homectl`** protege todo tu `$HOME` cuando el equipo está **apagado, bloqueado o suspendido** (borra automáticamente la clave LUKS de RAM al entrar en `suspend` y soporta TPM2/FIDO2).
* **Aegis** ofrece [montajes privados opcionales](PRIVATE_VAULTS.md) para aplicaciones Flatpak, aislamiento con Landlock y monitorización mediante Aegis EDR. El servicio privilegiado de custodia de claves sigue pendiente.
* Ambas capas son **complementarias**; en Fedora Atomic `systemd-homed` requiere `authselect enable-feature with-systemd-homed` y contexto SELinux explícito (`defcontext=system_u:object_r:user_home_dir_t:s0`), que dejaremos preconfigurado en la imagen `bootc`.

---

## 3. Experiencia *Frictionless* (Integración nativa KDE Plasma / Dolphin)

1. **Menús contextuales en KDE Dolphin (`/usr/share/kio/servicemenus/`):**
   * **Sobre binarios / AppImages / scripts:** *"Ejecutar aislado con Aegis (sin red)"* / *"Ejecutar aislado con Aegis (con red)"* → `aegis-run`.
   * **Sobre archivos descargados (PDF, imágenes, vídeos):** *"Abrir en visor aislado sin red"* → sandbox efímero sin `$HOME` ni internet.
   * **Sobre cualquier carpeta personal:** *"Proteger carpeta en bóveda cifrada Aegis"* → creación en 1 clic ligada a la cartera maestra `oo7`.
   * **Sobre aplicaciones `.desktop`:** *"Excluir de la VPN (vpnbypass)"* / *"Cifrar datos de esta app"*.
2. **Menos contraseñas, mayor protección:**
   * Sustituir teclear una passphrase larga repetidamente por **TPM2 + PIN corto** (y soporte opcional de huella/FIDO2) con caché temporal en `aegis-vaultd`.
3. **Notificaciones accionables (cero configuración manual):**
   * Apps Flatpak sensibles sin cifrar *(ya implementado)*.
   * Dispositivos USB nuevos vía `USBGuard` (permitir una vez / confiar / bloquear).
   * Alertas críticas EDR / FIM con botones directos de revisión o contención *(ya implementado en `aegis-watchd` y `aegis-edr`)*.

---

## 4. Hoja de Ruta Priorizada por Fases

### Fase 1 — Consolidación en Host actual y Aegis CLI/GUI
- [x] **Motor EDR por capas (`AEGIS-EDR-001..007`) + FIM de persistencia + UI `aegis-edr` / `EdrPage`** *(completado)*.
- [x] **Devcontainer aislado Podman (`.devcontainer/` + `--offline`)** *(completado)*.
- [x] **Catálogo completo de características (`docs/FEATURES.md`)** *(completado)*.
- [x] **Wrapper `aegis-run` con Linux Landlock (en Rust) + Menús contextuales de KDE Dolphin** (`strict`, `dev`, `media`, modo `--audit`, `aegisctl open-isolated` y `aegisctl desktop-menus`) *(completado)*.
- [x] **Hardening `sysctl` gestionado por Aegis (`aegisctl harden`):** `kernel.yama.ptrace_scope=2`, `kptr_restrict=2`, `dmesg_restrict=1`, `unprivileged_bpf_disabled=1`, `bpf_jit_harden=2`, `io_uring_disabled=2` *(completado)*.
- [x] **Comprobación anti-fugas IPv6 y MAC randomization (`aegisctl harden ipv6-check` / `mac-randomization`)** + **RQuickShare listo para entrega inmutable vía OSTree** (`scripts/r-quick-share-bwrap` priorizando `/usr/bin/r-quick-share` en lugar de updaters mutables en usuario) *(completado)*.
- [x] **Auto-limpieza del portapapeles (30 s) y Bluetooth bajo demanda / auto-apagado** (`aegisctl privacy` + `aegis-watchd`) *(completado)*.

### Cifrado por defecto de las aplicaciones Flatpak
Las aplicaciones empezarán cifradas y descifrar será una excepción que pide el usuario. Fuera de los navegadores se usa **Monitorización**, que protege los datos con la bóveda cerrada. Los navegadores usan **Estricto** porque guardan sesiones, cookies y contraseñas. Las tareas siguen el orden de implementación.

- [x] **Migración reanudable:** cada fase queda anotada junto a las bóvedas, sin claves. Si se interrumpe, Aegis muestra la aplicación como «Cifrado interrumpido» y, al reanudar, repite la copia si el perfil original no se ha movido, termina el cambio si la bóveda se comprueba de nuevo, o devuelve el original a su sitio. La clave se guarda antes de sustituir el perfil y se comprueba el espacio libre antes de empezar.
- [ ] **Cartera en la inicialización:** crear la clave maestra y exigir una copia de recuperación comprobada antes de cifrar. Crear, comprobar y restaurar copias ya funciona, pero es opcional.
- [ ] **Aplicaciones existentes:** migrarlas una a una con progreso. Ofrecer excluir las muy pesadas y las que arrancan con la sesión, que necesitan la cartera desbloqueada.
- [ ] **Aplicaciones nuevas:** crear la bóveda antes del primer arranque con la cartera vinculada al escritorio. El Flatpak de Fedora no incluye la [comprobación previa de Aegis](../integrations/flatpak/README.md), así que hay que cubrir la apertura inmediata tras instalar.
- [ ] **Modo según la aplicación:** aplicar Estricto a los navegadores e instalar `aegis-gocryptfs` con Aegis. Monitorización solo será un aviso en un navegador, tanto en la auditoría como en la interfaz.
- [ ] **Interfaz:** mostrar «Cifrada» como estado normal y «Sin cifrar» como excepción con **Volver a cifrar**. Retirar «Cifrado recomendado» y sus avisos. **Descifrar** explicará qué se pierde y cambiará el modo Estricto sin pasos manuales.
- [ ] **Compartir datos sin descifrar:** autorizar a otra aplicación en una bóveda en modo Estricto. Hoy ese modo solo admite a la propietaria e Interactivo concede permisos de 30 segundos.

### Fase 2 — Separación de privilegios, TPM2 + PIN y Periféricos
- [ ] **Demonio `aegis-vaultd` + `systemd-creds` (TPM2 + PIN / biometría opcional):** mover el keyring `oo7` a `/var/lib/aegis/keyrings/<uid>/` (`root:root 0600`) con caché segura en memoria `mlock` y comunicación D-Bus/Polkit.
- [x] **Montaje privado bajo demanda** para Flatpak desde GTK y CLI.
- [ ] **Integración general de los montajes privados** con lanzadores, enlaces, activación D-Bus y gestión de instancias.
- [ ] **Integración de `USBGuard` en Aegis:** notificaciones interactivas contra BadUSB y vista de dispositivos confiables en GTK4.
- [x] **Centro de control nativo en GTK4 y Libadwaita** con `aegis-gtk` como interfaz oficial.

### Fase 3 — Distribución Propia Inmutable (`bootc` / OCI basada en Fedora Atomic)
- [ ] **Imagen OCI `bootc` firmada con `cosign`:** instalar todos los binarios y lanzadores de Aegis en `/usr/bin/` (partición inmutable de solo lectura) y verificar criptográficamente las actualizaciones.
- [ ] **`homectl` (`systemd-homed`) preconfigurado de fábrica:** `$HOME` cifrado con LUKS2 + Btrfs, SELinux integrado, borrado de clave al suspender y soporte nativo de TPM2 + PIN / FIDO2.
- [ ] **Adopción de `run0` y eliminación de SUID:** migrar flujos de elevación de `sudo`/`pkexec` a `systemd` `run0` (patrón `secureblue`).
- [ ] **`hardened_malloc` selectivo:** activado globalmente con perfil de exclusión automática para Steam/Proton y cargas de gaming.
- [ ] **Protección DMA, Kernel y Disco:** `iommu=force`, `efi=disable_early_pci_dma`, blacklist de módulos legacy (`firewire-core`, `cramfs`, `hfsplus`, `udf`), `zram` sin swap en disco y **LUKS2 + TPM2 measured boot + PIN**.
- [ ] **Aislamiento de escritorio avanzado:** Xwayland bajo demanda (juegos/Proton), navegador endurecido con perfiles separados (Banca vs. General en bóvedas distintas) y soporte opcional de **MicroVMs KVM** bajo demanda para perfiles críticos.
