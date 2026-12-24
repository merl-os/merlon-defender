# Control experimental de bóvedas Flatpak

En **Bóvedas → Mis bóvedas**, despliega una bóveda directa gestionada por la cartera de AEGIS y elige su modo en **Acceso a los datos**. El cambio necesita la aplicación y la bóveda cerradas. Si están abiertas, AEGIS pide confirmación para cerrarlas antes. La selección se guarda en `~/.config/aegis/vault-access/ID.mode` y se aplica al siguiente montaje iniciado por AEGIS.

| Modo | Efecto |
|---|---|
| Monitorización (`monitor`) | Comportamiento inicial con gocryptfs del sistema y las alertas configuradas en el EDR. |
| Interactivo (`interactive`) | KDialog pide permiso para solicitudes externas. Cancelar, esperar 20 segundos o no disponer de diálogo deniega el acceso. La decisión se recuerda hasta 30 segundos para el proceso solicitante. En la apertura privada se aplica el modo estricto. |
| Estricto (`strict`) | El sistema de archivos comprueba la identidad de la aplicación antes de abrir archivos y directorios. Los procesos sin identidad coincidente reciben un error de permisos. |

```sh
aegisctl vault access com.valvesoftware.Steam
aegisctl vault access com.valvesoftware.Steam strict
# Para volver al comportamiento anterior con la bóveda cerrada
aegisctl vault access com.valvesoftware.Steam monitor
```

La consulta muestra la política configurada. Comprueba el montaje del escritorio con `findmnt -M "$HOME/.var/app/ID" -o FSTYPE`. Los modos protegidos usan `fuse.gocryptfs-strict` o `fuse.gocryptfs-interactive`. Una apertura privada queda fuera del espacio de montaje del escritorio. Para quitar el cifrado permanentemente hay que volver antes a monitorización.

## Alcance

El componente compara los metadatos de solo lectura de Flatpak y el registro de instancia. Las decisiones se asocian al identificador de tarea de FUSE, inicio, ejecutable y espacio de montaje. El propietario se vuelve a validar después de cinco segundos. Los hilos de una aplicación pueden generar solicitudes distintas. Solo se permite un diálogo simultáneo por montaje.

El control se aplica en las operaciones de apertura, creación y modificación indicadas en `hooks.py`. Incluye excepciones para la preparación de directorios por Flatpak, bubblewrap y el portal y para la caché del cargador en `.ld.so`. En Steam, Flatpak y bubblewrap pueden consultar el destino de los enlaces de perfil `data`, `config` y `cache`. Flatpak también necesita resolver los enlaces directos de `usr/etc` de Steam Runtime al preparar el entorno del cliente y los juegos. Estas excepciones solo cubren la lectura del destino del enlace. Bubblewrap también puede abrir en modo de solo lectura el archivo de bloqueo `usr/.ref` de esos entornos durante el arranque. Los nombres y atributos básicos pueden seguir visibles. El permiso concedido a un archivo ya abierto sigue vigente hasta su cierre. El modo estricto no impide que una aplicación autorizada comparta información.

La configuración, los ejecutables y el llavero pertenecen al usuario. Este control no constituye una política obligatoria global contra código que controle esa cuenta o tenga privilegios administrativos. Los montajes externos de Plasma Vault, aplicaciones que accedan a otras copias y archivos externos quedan fuera del control de AEGIS. Utiliza datos de prueba antes de adoptar el modo estricto con una aplicación nueva.

## Construcción y verificación

El script compila un binario independiente a partir del commit fijado de gocryptfs 2.6.1 con la implementación criptográfica de Go. No cambia el formato del disco. Requiere Git, Go, Python 3, compilador de C y FUSE. El binario local requiere reconstrucción al actualizar la base o sus dependencias.

```sh
git clone --depth=1 --branch v2.6.1 https://github.com/rfjakob/gocryptfs.git /tmp/aegis-gocryptfs-src
bash integrations/gocryptfs/build.sh /tmp/aegis-gocryptfs-src ./aegis-gocryptfs
bash integrations/gocryptfs/test.sh ./aegis-gocryptfs com.valvesoftware.Steam
install -Dm755 ./aegis-gocryptfs ~/.local/lib/aegis/aegis-gocryptfs
install -Dm644 /tmp/aegis-gocryptfs-src/LICENSE ~/.local/lib/aegis/gocryptfs.LICENSE
```

La prueba necesita un Flatpak instalado en el sistema con shell y grep. Sustituye el comando de inicio del cliente por una prueba de archivos sobre un perfil temporal. Comprueba lectura y escritura del propietario, denegación de lectura, listado y borrado en el escritorio y reapertura con gocryptfs estándar.
