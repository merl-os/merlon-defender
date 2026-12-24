# Aegis Security Center — Catálogo de Características Implementadas

> Inventario actualizado de toda la funcionalidad **real y verificada** disponible hoy en Aegis (`aegis-core`, `aegisctl`, `aegis-run`, `aegis-watchd` y la interfaz nativa **`aegis-gtk`** en GTK4 + Libadwaita).

---

## 1. Motor Central y Auditoría Multi-Distro (`aegis-core`)

* **6 Escudos Modulares (`Shield` trait) con puntuación 0–100:**
  1. `network-dns`: Blocky DNS, `systemd-resolved`, DoH/DoT, prevención de fugas ISP (`dns=none` en NetworkManager), túnel WARP y sincronización horaria autenticada Chrony NTS.
  2. `firewalls`: Firewall entrante adaptado a la distro (`firewalld` `drop`, `ufw` `deny`, `nftables` `policy drop`) + cortafuegos de aplicaciones salientes **OpenSnitch** (`deny`) + verificación de exclusión segura del túnel WARP.
  3. `hardware-firmware`: UEFI Secure Boot, bloqueo del kernel (*lockdown*), firmas de módulos (NVIDIA/akmods), `fwupd` HSI e inspección de `/sys/class/firmware-attributes/`.
  4. `vaults`: Estado de bóvedas cifradas (`gocryptfs`), monitor `vault-autolockd`, cartera maestra `oo7` y protección contra volcados de memoria.
  5. `isolation`: Endurecimiento de navegadores y apps Flatpak (`!x11`, `!home`, `!host`), aislamiento Wayland, sandbox de juegos (`bwrap` / Steam Flatpak).
  6. `system-updates`: SELinux Enforcing / AppArmor, endurecimiento `sysctl` y parámetros de kernel (`init_on_alloc=1`, `slab_nomerge`), actualizaciones desatendidas.
* **Soporte Multi-Distro (5 perfiles + tests de integración en contenedor desde cero):**
  * **Fedora Kinoite** (`rpm-ostree` + `firewalld` + SELinux)
  * **Fedora Workstation** (`dnf`/`dnf5` + `firewalld` + SELinux)
  * **Ubuntu** (`apt` + `ufw` + AppArmor)
  * **CachyOS** (`pacman` + `ufw` + `sdboot-manage`/Limine/GRUB)
  * **Bluefin Dakota** (`bootc`/`composefs` + `nftables` + `/etc/aegis/bootc/`)
* **Aprovisionamiento por fases**. En el equipo real, `aegisctl bootstrap` sin privilegios configura únicamente el escritorio y los archivos personales. La ejecución como administrador configura el sistema, carga solo la configuración de sistema y excluye el directorio personal. `--user` identifica la cuenta para las reglas de WARP. `--system-only` exige privilegios y limita la operación al sistema. El instalador eleva las operaciones mediante el [asistente de administración](ADMINISTRATION.md). `--dry-run` ofrece una vista previa. Para pruebas sin servicios reales se pueden usar `--container-mode` y `--root <sysroot>`.
* **Reversión de archivos**. `aegisctl bootstrap --rollback` usa el manifiesto de su fase. Guarda el original antes de reemplazar un archivo y registra la huella de la versión instalada. Si detecta cambios posteriores conserva el archivo y la copia original. Sin manifiesto, incluidas las instalaciones antiguas, deja los archivos intactos. Los manifiestos privados de sistema y usuario se guardan en `/var/lib/aegis/bootstrap/manifest.json` y `~/.local/state/aegis/bootstrap/manifest.json`. La reversión cubre los archivos registrados, y deja los paquetes, las reglas activas de cortafuegos, las opciones de arranque aplicadas mediante comandos, los permisos de Flatpak y el estado de los servicios para revisión aparte.
* **Configuración por capas:** defaults internos → `/etc/aegis/aegis.toml` (perfil de distribución) → `~/.config/aegis/aegis.toml` (preferencias de usuario).
* **Exportación de informes:** salida en Markdown (`--markdown`) y JSON (`--json`) desde CLI y GUI.

---

## 2. Red, DNS Cifrado, VPN y Cortafuegos

### DNS y Blocky (`dns_config.rs` · `aegisctl dns` · `aegis-dns`)
* **3 modos de operación con transición segura (sin cortar internet):**
  * `Blocky Local Proxy` (`127.0.0.1:5354`, caché + filtrado HaGeZi + DoH/DoT).
  * `Direct DoT` (`systemd-resolved` directo con TLS sin Blocky).
  * `System DHCP` (útil para portales cautivos).
* **Protocolo cifrado configurable:** `DoH + DoT (parallel_best)`, `Solo DoH (HTTPS 443)` y `Solo DoT (TLS 853)`.
* **7 proveedores DNS curados:** Quad9 + DNS4EU, Quad9 Protective, DNS4EU Protective, Cloudflare Security, Cloudflare, Digitale Gesellschaft y AdGuard.
* **7 niveles de filtrado HaGeZi** (`Off` → `Ultimate + TIF`), privacidad de logs (`log.privacy`), pausa rápida de 5 minutos, reanudación y recarga de listas.

### VPN Global y Split-Tunneling (`vpn_config.rs` · `aegisctl vpn` · `aegis-vpn`)
* **Control del túnel global (`wg-quick@warp.service`):** conectar/desconectar al instante y 3 políticas de arranque (`Global Always On`, `On-Demand Manual`, `VPN Disabled`).
* **Excepciones de apps Flatpak en 1 clic (sin contraseña de root):** gestiona `~/.config/systemd/user/app-flatpak-<id>-.scope.d/10-slice.conf` con `Slice=vpnbypass.slice` y muestra en vivo qué procesos están saliendo fuera de la VPN ahora mismo.
* **Excepciones de apps nativas (`.desktop`):** envuelve o revierte lanzadores con `sin-warp` (sin root).
* **Excepciones por destino IPv4 / CIDR persistentes:** tabla `nftables` `inet aegis_vpn_cidrs` (`fwmark 0xca6c`) + unidad `aegis-vpn-cidrs.service`.

### Conexiones por aplicación (`app_network.rs` · `aegis-watchd` · página **Conexiones** de `aegis-gtk`)
* **Qué dominios usa cada aplicación, sin root:** el registro de Blocky no indica quién pregunta porque las consultas pasan por `systemd-resolved`. Aegis cruza las direcciones que devolvió cada consulta con los sockets abiertos de cada aplicación. Si varios dominios comparten dirección, marca el resultado como probable.
* **Ruta de cada aplicación:** por la VPN, excluida por el usuario o fuera de la VPN sin estar excluida, que es lo único que pide revisión.
* **Límites:** `aegis-watchd` mira los sockets cada 5 segundos, así que una conexión más breve puede quedar sin aplicación. Las consultas bloqueadas o sin dirección aparecen aparte porque nadie llega a conectarse.
* **Privacidad:** el registro solo guarda aplicaciones, direcciones y horas en `$XDG_RUNTIME_DIR/aegis/connections.json`, con permisos 0600, y desaparece al apagar el equipo.

### OpenSnitch Outbound App Firewall (`opensnitch_config.rs` · `aegisctl opensnitch` · `aegis-opensnitch`)
* **Control del demonio y UI:** iniciar/detener/reiniciar `opensnitch.service` (o `opensnitchd.service`), activar/desactivar arranque al inicio y lanzar `opensnitch-ui`.
* **Edición JSON no destructiva de `/etc/opensnitchd/default-config.json`:** `DefaultAction` (`deny`/`allow`/`reject`), `DefaultDuration` (`once`/`until restart`/`always`), `ProcMonitorMethod` (`ebpf`/`proc`/`audit`), `Firewall` (`nftables`/`iptables`), `InterceptUnknown`, `QueueBypass`, `EnableChecksums`, `FlushConnsOnStart` y `LogLevel`.
* **Comprobación de seguridad WARP:** verifica que `/etc/opensnitchd/system-fw.json` excluye el endpoint WireGuard de Cloudflare WARP antes de aplicar `Deny`/`Reject`.
* **Gestor de reglas guardadas:** listado filtrado (`All`, `Allow`, `Deny`, `System`) y eliminación segura con protección de reglas de sistema.

### Compartición local endurecida (LAN)
* **Samba solo lectura en `~/Público`:** SMB3 obligatorio, cifrado obligatorio (`server smb encrypt = required`), contexto SELinux `samba_share_t` restringido a `/var/home/<user>/Público(/.*)?` y reglas `firewalld` limitadas a la LAN local.
* **RQuickShare (Samsung Quick Share) en Bubblewrap + OSTree:** aislado con `scripts/r-quick-share-bwrap` (prioriza binario inmutable `/usr/bin/r-quick-share` provisto por OSTree para evitar updaters mutables en espacio de usuario), puerto estático y reglas OpenSnitch LAN/mDNS.

### Sandbox nativo Landlock, Menús KDE Dolphin, Kernel Hardening y Privacidad (Fase 1)
* **Aislamiento con Landlock** (`aegis-run`). Requiere [ABI 10 o superior](https://docs.kernel.org/userspace-api/landlock.html). Rechaza la ejecución si no puede aplicar el filtro de sockets Unix, señales y puertos TCP y UDP. Los perfiles `strict` y `dev` permiten modificar el directorio de trabajo salvo en raíces sensibles. `dev` también comparte cachés de desarrollo y permite conexiones TCP al puerto 443. `media` permite archivos seleccionados y sockets concretos de Wayland, PipeWire y PulseAudio. Las aplicaciones que dependan de D-Bus, de portales o de X11 pueden perder funciones. `--allow-tcp` añade puertos de salida. `--allow-net` permite TCP y UDP sin levantar el aislamiento de sockets Unix ni de señales.
* **Entorno y límites**. Cada ejecución dispone de un `TMPDIR` temporal, una lista reducida de variables de entorno y los descriptores de entrada y salida estándar. `--desktop` también sustituye el directorio personal y el de trabajo por el temporal. Conserva el código de salida y extrae las AppImage en vez de montarlas con FUSE. Los archivos compartidos mediante `--rw`, los flujos estándar, los servicios multimedia permitidos y las cachés de `dev` siguen siendo recursos compartidos. Revisa los permisos con `--dry-run --json` o `--audit` y la compatibilidad con `--info`.
* **Menús contextuales de KDE Dolphin (`desktop_menus.rs` · `aegisctl desktop-menus` · `aegisctl open-isolated`):** instala KIO6 ServiceMenus en `~/.local/share/kio/servicemenus/` para ejecutar binarios, scripts y AppImage en un espacio temporal, abrir PDFs/imágenes/vídeos en solo lectura con un visor Flatpak sin red (o, si no hay ninguno, con un visor del sistema bajo `aegis-run` con perfil `media`) y gestionar bóvedas o exclusiones VPN en 1 clic.
* **Hardening de kernel y red (`hardening.rs` · `aegisctl harden`):** perfil `sysctl` gestionado en `/etc/sysctl.d/99-aegis-hardening.conf` (`yama.ptrace_scope=2`, `kptr_restrict=2`, `dmesg_restrict=1`, `unprivileged_bpf_disabled=1`, `bpf_jit_harden=2`, `io_uring_disabled=2`), detector anti-fugas IPv6 (`aegisctl harden ipv6-check`) y MAC randomization Wi-Fi con preservación de MAC Ethernet (`aegisctl harden mac-randomization on|off`).
* **Privacidad e higiene de hardware (`privacy.rs` · `aegisctl privacy` · `aegis-watchd`):** auto-limpieza configurable del portapapeles e historial de KDE Klipper (p. ej. 30 s, sin guardar texto plano en disco) y control de Bluetooth bajo demanda con auto-apagado tras N minutos sin dispositivos conectados.

---

## 3. Bóvedas Cifradas por Aplicación y Cartera Maestra (`oo7`)

* **Universal Flatpak Vaulting (`vault_manager.rs` · `vault_monitor.rs` · `aegisctl vault` · `aegis-vaults`):**
  * Monta una bóveda `gocryptfs` dedicada **directamente** sobre `~/.var/app/<app_id>` (`flatpak-<app_id>.enc`), sin symlinks frágiles (con `-nonempty` resistente a archivos de `plasma-browser-integration`).
  * Cifrado y descifrado con rollback seguro. Un cifrado interrumpido se reanuda o se deshace sin perder datos. Soporte especial para Steam manteniendo `SteamLibrary` de juegos en NVMe fuera de FUSE para máximo rendimiento.
  * Las aplicaciones cifradas que arrancan con la sesión (`~/.config/autostart`) abren antes su bóveda. Aegis ajusta su entrada al cifrarlas, `aegis-watchd` la revisa por si la aplicación la vuelve a escribir y al descifrarlas se recupera el comando original.
  * **Monitor de Bóvedas y autocierre integrados nativamente en Rust** dentro de `aegis-watchd`, `aegis-ui`, `aegis-gtk` y el icono de bandeja de Aegis (sin widgets externos ni daemons Python separados): detecta apps accediendo en vivo vía `/proc` + cgroups Flatpak, muestra cuenta atrás de autocierre, permite pausar autocierre o cerrar todas en 1 clic y retira automáticamente el antiguo widget externo al instalar.
* **Aegis Master Wallet (`wallet.rs` · `aegisctl wallet`):**
  * Basada en `oo7` (AES-256-CBC + PBKDF2-SHA256 + HMAC) en `~/.local/share/aegis/keyrings/v1/aegis-vaults.keyring`.
  * Genera una **clave CSPRNG única de 256 bits por cada bóveda** mientras el usuario solo necesita recordar una única **Contraseña Maestra** (con soporte de rotación sin recifrar bóvedas).
* **Sugerencias proactivas de cifrado:** `aegis-watchd` detecta apps Flatpak sensibles sin cifrar (navegadores, mensajería, gestores de contraseñas, Steam) y envía notificaciones interactivas (*Cifrar* / *No volver a recordar*, persistido en `~/.config/aegis/vault-suggestions.json`).

---

## 4. EDR por Capas y Monitor de Amenazas (`edr.rs` · `aegisctl edr` · `aegis-edr`)

* **Capa 0 — Heurística en vivo y FIM en `aegis-watchd` (activa sin root):**
  * `AEGIS-EDR-001`: acceso cruzado de un proceso ajeno a `~/.var/app/<otra-app>/`.
  * `AEGIS-EDR-002`: acceso no autorizado a la cartera maestra `oo7`.
  * `AEGIS-EDR-003`: ejecución *fileless* (`memfd:`, `/dev/shm/`) o binarios temporales `(deleted)`.
  * `AEGIS-EDR-004`: secuestro de shell / `sudo` hijack (`alias sudo=`, `LD_PRELOAD`, `curl|sh`, `/dev/tcp/`) en `~/.bashrc`, `~/.zshrc` y `~/.profile`.
  * `AEGIS-EDR-005`: persistencia sospechosa en `~/.config/autostart` y `~/.config/systemd/user` + **FIM ligero** de cambios en dotfiles, autostart, servicios de usuario y `~/.local/bin`.
  * `AEGIS-EDR-006`: robo de credenciales de desarrollo/nube (`~/.ssh`, `~/.aws`, `~/.kube`, `~/.git-credentials`, `~/.cargo/credentials*`, `~/.pypirc`, `~/.npmrc`) con listas blancas específicas por credencial.
  * `AEGIS-EDR-007`: detección de posible exfiltración / tunneling DNS de alta entropía en logs de Blocky. Si el usuario tiene Radicle, admite hasta 3 direcciones de nodo mal formadas (`<id>@<host>`) por dominio.
  * Configuración persistente por regla y lista blanca de procesos en `~/.config/aegis/edr.toml`, contención 1-clic (`kill -9`) y autoprueba Purple Team de 7 tests (`aegisctl edr self-test`).
* **Capa 1 — Reglas de kernel `auditd`:** generador e instalador 1-clic de `/etc/audit/rules.d/99-aegis-edr.rules` (`aegisctl edr install-auditd`).
* **Capa 2 — Cilium Tetragon eBPF:** generador y despliegue de `TracingPolicy` (`Detect-Only` o `Enforce SIGKILL`) + Quadlet Podman (`aegis-tetragon.container`) + lector JSON integrado en `Live Activity`.
* **Suite Red Team / Purple Team reproducible (`tests/redteam/`):**
  * `run-isolation-audit.sh`: auditoría 6×6 offline con Flatpaks efímeros (`io.aegis.VaultCanary` + `io.aegis.RedTeamProbe`).
  * `run-edr-purple-test.sh` y «Probar detección» usan el mismo diagnóstico que `aegisctl edr self-test`. Simula cinco situaciones con procesos reales y datos ficticios en un perfil temporal. Comprueba los avisos de esa ejecución en Actividad y su retirada tras la limpieza. Respeta las reglas desactivadas y las excepciones. El resultado solo es completo si supera las siete pruebas. La comprobación cubre las heurísticas locales. Los sensores del kernel y el bloqueo del navegador se verifican por separado.

---

## 5. Servicios, Firmware, Watchdog e Interfaces Gráficas

* **Visor de Servicios y Daemons (`services.rs` · `aegisctl services` · `aegis-services`):** vista estilo Windows `services.msc` para unidades `systemd` de Sistema y Usuario con filtros (`Activos`, `Boot`, `Seguridad`, `Fallidos`, búsqueda) y control completo (`start`/`stop`/`restart`/`enable`/`disable`) vía Polkit.
* **Inspector BIOS / UEFI / Hardware (`bios.rs` · `aegisctl bios` · `aegis-firmware`):** DMI de placa y BIOS, Secure Boot, `fwupd` HSI y atributos `/sys/class/firmware-attributes/`.
* **Watchdog de escritorio e icono de bandeja KDE (`aegis-watchd`):**
  * **Icono nativo en la barra de tareas / bandeja de KDE Plasma (`StatusNotifierItem` + `DBusMenu` sobre `zbus`):** escudo dinámico según estado (`security-high` / `security-medium` / `security-low`), tooltip con elementos por revisar, comprobaciones incompletas y alertas EDR, clic izquierdo para abrir el resumen de seguridad, las alertas del detector y los últimos avisos y menú contextual con accesos rápidos a cada módulo, limpieza de portapapeles y toggle de Bluetooth.
  * **Notificaciones de sesión.** Aegis muestra avisos Adwaita en primer plano y usa el escritorio en segundo plano. La campana reúne los últimos 30 avisos en `$XDG_RUNTIME_DIR/aegis-notices`. Cada aviso abre una ficha con la hora, el riesgo, los pasos recomendados y un enlace al módulo correspondiente. Los datos del evento pueden incluir rutas y nombres de procesos.
  * **Coste del arranque (`startup.rs`):** mide lo que usa cada aplicación que se abre al iniciar sesión: procesador y disco durante su primer minuto, y lo que tarda en terminar de cargar. Espera dormido a que systemd cree su grupo de control y no necesita root. Une cada Flatpak con la entrada que lo abrió y descuenta lo que espera a la contraseña de su bóveda. Guarda solo la última medición de cada una en `~/.local/state/aegis/startup.json`, con permisos 0600, que es lo que enseña el Administrador de tareas. No mide las que ya estaban abiertas cuando se inicia `aegis-watchd`.
  * **Consumo contenido:** el demonio no repite trabajo si nada ha cambiado. Mientras un proceso conocido siga usando una bóveda solo mira ese proceso (`vault_monitor/scan.rs`), pide las conexiones directamente al kernel (`app_network/sockets.rs`), recuerda las respuestas lentas hasta que cambia el archivo del que dependen (`memo.rs`), lee la firma de un módulo grande solo del final de su archivo (`kernel_modules.rs`) y del diario del sistema solo abre los archivos recientes (`journal.rs`), porque `journalctl` los lee todos y al iniciar sesión eso supone más de 1 GB de disco.
  * Monitoriza actualizaciones `rpm-ostree`/`bootc`, Flatpak, desincronizaciones NVIDIA host↔Flatpak (con auto-sync), Blocky, degradación de escudos, sugerencias de bóvedas, alertas críticas EDR/FIM, auto-limpieza de portapapeles y auto-apagado de Bluetooth.
* **Interfaz gráfica por defecto (`aegis-gtk` — GTK4 + Libadwaita nativo):**
  * Panel de Control unificado single-instance (`io.aegis.ControlCenter`) en español que sigue automáticamente el tema claro/oscuro de KDE Plasma vía XDG Portal, con diálogos nativos `AdwAlertDialog`, navegación `--page <sección>`, minimizar/restaurar con `--toggle` y motor `aegis-core` desacoplado para poder añadir futuros frontends (p. ej. Qt) sin duplicar lógica.
* **Devcontainer aislado (`.devcontainer/` + `scripts/dev-container.sh`):** entorno de desarrollo Podman que monta **solo el repositorio** (`/workspace`), sin `$HOME`, sin bóvedas, sin D-Bus, con `--cap-drop=ALL`, `no-new-privileges` y modo `--offline` (`--network=none`).
