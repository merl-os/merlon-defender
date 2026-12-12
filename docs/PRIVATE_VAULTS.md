# Apertura privada de un Flatpak

**Steam dispone de una vía experimental con un portal propio.** Las demás aplicaciones siguen usando el portal del escritorio. Sus auxiliares pueden escribir datos fuera de la bóveda. Evita la apertura privada de otras aplicaciones que necesiten lanzar procesos mediante ese portal.

Esta opción experimental se aplica a un solo arranque de una aplicación instalada con una bóveda directa de Aegis. Cierra la aplicación y su bóveda del escritorio. En **Bóvedas → Aplicaciones Flatpak** pulsa **Abrir en privado**. También puedes ejecutar la siguiente orden con el identificador de tu aplicación.

```sh
aegisctl vault run-private org.example.App
```

El comando espera hasta que termina Flatpak. Para cerrar la bóveda privada hay que salir de la aplicación, incluidos sus procesos en segundo plano. La acción de cerrar las bóvedas del escritorio solo afecta a los montajes de ese escritorio. El modo manual pide la clave. Los otros modos pueden usar el llavero vinculado.

## Alcance

- El supervisor crea espacios de nombres de usuario, montaje y procesos. La identidad 0 del primer espacio de usuario corresponde al usuario sin privilegios del escritorio. Antes de ejecutar Flatpak se recuperan los números de usuario y grupo originales en un segundo espacio de usuario.
- La clave de la bóveda llega a gocryptfs por una tubería. Aegis comprueba la propagación privada y el montaje antes de iniciar la aplicación. Si falla, cancela el arranque. Al salir el supervisor del espacio de procesos, sus procesos restantes terminan.
- El bloqueo cooperativo evita aperturas simultáneas desde Aegis mientras el comando está activo. Plasma Vault y otros programas externos pueden ignorar ese bloqueo. Evita abrir la misma bóveda por otras vías.
- Los lanzadores ordinarios y la apertura al desbloquear la sesión siguen usando el montaje compartido. Elige **Bajo demanda** o **Manual** y usa el botón privado en cada arranque. Un Flatpak sin integración puede escribir en el directorio vacío si se inicia directamente.
- El aislamiento mantiene el montaje fuera de la vista normal del escritorio. No garantiza confidencialidad frente a código con tu misma identidad, acceso al llavero, permisos de depuración o privilegios administrativos. La propia aplicación conserva acceso a los datos descifrados y sus permisos de red.
- Se necesitan namespaces de usuario habilitados, util-linux, FUSE, gocryptfs y Flatpak. Los portales, procesos auxiliares y aplicaciones con instancias compartidas requieren validación individual.

## Prueba de integración

La prueba ignorada `disposable_private_flatpak` requiere un HOME temporal vacío bajo /tmp y AEGIS_TEST_FLATPAK con un ID instalado en el sistema cuyo runtime proporcione /bin/sh y grep. Sustituye el comando de la app por una prueba de archivos. Comprueba aislamiento durante el uso, persistencia al reabrir y rechazo de un punto de montaje ocupado. Ejecuta el binario de pruebas de aegis-core sin privilegios y con directorios XDG de datos, configuración y caché temporales.

### Steam y el portal de Flatpak

Steam inicia auxiliares mediante `flatpak-spawn`. El portal de la sesión normal crea esos procesos fuera del montaje privado. Para `com.valvesoftware.Steam`, el supervisor inicia un bus D-Bus independiente y una instancia de `flatpak-portal` dentro del mismo espacio de montaje que el cliente. El socket y la configuración viven en un tmpfs privado. Aegis espera a que el portal esté listo y cancela el inicio si falla. El bus no activa servicios del escritorio, lo que puede limitar notificaciones, selectores de archivos y enlaces externos.

Se requieren `/usr/libexec/flatpak-portal`, `/usr/bin/gdbus` y `/usr/bin/dbus-daemon`. En Fedora Atomic también se admite una copia del ejecutable en `~/.local/lib/aegis/dbus-daemon` extraída del RPM firmado de Fedora correspondiente a la versión instalada de dbus-libs. Esta copia local requiere mantenimiento tras actualizaciones de dbus-libs. El bus del escritorio permanece sin cambios.

Para ejecutar la prueba desechable de Steam, usa `AEGIS_TEST_FLATPAK=com.valvesoftware.Steam` y, si falta el ejecutable del sistema, indica su ruta absoluta con `AEGIS_TEST_DBUS_DAEMON`. El ensayo ejecuta `flatpak-spawn true`, verifica que el auxiliar pueda leer un archivo del cliente y comprueba la escritura en sentido inverso con `--share-pids`. El escritorio debe seguir viendo el directorio vacío. Esta prueba no ejecuta juegos de Proton.
