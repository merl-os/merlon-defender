# Preparar una migración con Aegis

## 1. Establecer la referencia

En **Protección en tiempo real → Integridad del arranque**, revisa el estado de Secure Boot y abre **Ver claves**. Aegis consulta las variables EFI en modo de lectura y utiliza OpenSSL para mostrar el titular, el emisor y la fecha de fin de validez. Pulsa en un certificado para copiar su huella SHA-256 y contrastarla con una copia conocida.

- La clave de plataforma (PK) controla las claves de actualización (KEK). La lista db recoge las firmas permitidas y dbx las revocaciones. La [especificación UEFI](https://uefi.org/specs/UEFI/2.10/32_Secure_Boot_and_Driver_Signing.html) describe el papel de cada lista.
- Las [claves MOK de Linux](https://docs.redhat.com/en/documentation/red_hat_enterprise_linux/10/html/managing_monitoring_and_updating_the_kernel/signing-a-kernel-and-modules-for-secure-boot) se muestran aparte. Aegis consulta la variable MokListRT que expone shim. Una fecha vencida y una revocación son datos distintos.
- El resumen compara las cinco variables con sus huellas guardadas. Si falta alguna, indica qué comparación queda pendiente. Una coincidencia solo confirma que los datos observados se mantienen respecto a esa referencia local.

Despliega **Referencia local** para consultar el inventario completo. Si aún no tienes una referencia, pulsa **Guardar referencia** en un sistema que consideres fiable. El archivo se crea con permisos 0600 y no se sobrescribe. La ruta predeterminada es `~/.local/share/aegis/boot-reference.json`. Se respeta `XDG_DATA_HOME`. Conserva también una copia fuera del equipo.

Para trabajar con una ruta independiente desde la CLI usa estos comandos.

```bash
aegisctl edr boot
aegisctl edr boot --save "$HOME/kinoite-antes.json"
aegisctl edr boot --compare "$HOME/kinoite-antes.json"
```

La comparación devuelve 0 si los datos coinciden, 2 si cambiaron y 1 si falló la operación de archivo. Dos valores sin verificar pueden coincidir. Revisa los campos desconocidos antes de confiar en el resultado. La línea de arranque y las variables EFI se comparan por SHA-256. La referencia guarda además las opciones de arranque en texto, sin las que cambian con cada versión del sistema. El inventario utiliza los nombres de /proc/modules y consulta los firmantes declarados por modinfo en disco. No verifica el código cargado en memoria. Los datos de origen y digest de imagen tampoco validan por sí mismos la firma del proveedor.

## 2. Revisar la detección

```bash
aegisctl edr render-auditd
aegisctl edr render-tetragon
aegisctl edr status
```

Las reglas de auditd registran lecturas con EUID 0 en directorios de navegador presentes al instalar las reglas, para la arquitectura b64. Los registros se consultan con `ausearch -k aegis-edr-browser` con permisos suficientes. Si creas un perfil o montas una bóveda después, revisa las reglas y los límites de montaje. El registro de auditd no se importa automáticamente a Actividad.

Tetragon observa aperturas de archivos concretos en perfiles nativos y Flatpak. Una apertura puede ser legítima y no demuestra que se hayan leído o enviado datos. El UID efectivo se usa si está disponible, con el UID del proceso como alternativa. El perfil Flatpak procede de la ruta de destino. El padre y el servicio dependen de los metadatos recibidos. Las sesiones con nombres variables tienen cobertura parcial mediante auditd y el escaneo de descriptores.

Tras revisar las plantillas, `aegisctl edr install-auditd` y `aegisctl edr stage-tetragon` modifican reglas del sistema. El segundo comando puede reiniciar el sensor y sustituye la política anterior. Comprueba los registros del servicio y prueba con un perfil desechable antes de activar bloqueos. El indicador general `--enforce` se aplica a los selectores de bóvedas y credenciales. Para evaluar el bloqueo de un lector específico, usa primero `aegisctl edr render-tetragon --block-browser-reader /ruta/al/ejecutable`. La misma opción en `stage-tetragon` solicita SIGKILL para ese ejecutable en aperturas vigiladas y debe repetirse al regenerar la política. Puede provocar pérdida de trabajo. No garantiza impedir la primera lectura.

## 3. Comparar después del cambio

Bluefin Classic utiliza el perfil Fedora Atomic para paquetes y argumentos del kernel y los temporizadores de actualización de Bluefin. Dakota conserva su perfil de imagen bootc. Comprueba la variante, el origen de la imagen, NVIDIA, las claves y los servicios antes de aceptar cambios.

Pulsa **Comparar**. El resultado muestra primero lo que hay que revisar y después lo que explica una actualización del sistema: la versión, el kernel y los módulos de un firmante que ya estaba en la referencia. Fedora firma los módulos de cada kernel con una clave nueva del mismo nombre, así que una clave distinta solo se acepta si el kernel también cambió. Con la referencia predeterminada, aegis-watchd compara al iniciar y cada 15 minutos, y avisa solo si queda algo por revisar. Un módulo puede aparecer por conectar un periférico. Revisa los cambios antes de archivar la referencia y guardar otra. El monitor puede perder cambios transitorios. Un atacante con control del kernel o de la cuenta puede manipular estas mediciones locales.

## 4. Escudo de credenciales del navegador

Abre **Protección en tiempo real → Escudo de credenciales del navegador → Cookies, contraseñas y sesiones**. El modo inicial es Monitorizar. Para bloquear, selecciona el modo y marca los navegadores. Comprueba los ejecutables en Actividad y revisa las rutas antes de aplicar. El diálogo muestra todas las excepciones. Cada lista admite entre una y ocho rutas absolutas separadas por comas. Las aplicaciones sin marcar conservan la monitorización de la política base.

| Modo | Lector fuera de la lista con EUID distinto de 0 | Lector fuera de la lista con EUID 0 |
| --- | --- | --- |
| Monitorizar | Registra | Registra |
| Proteger | Envía SIGKILL | Registra |
| Estricto | Envía SIGKILL | Envía SIGKILL |

Las excepciones son independientes para Firefox, Chromium, Chrome, Brave y LibreWolf. Una excepción permite la ruta exacta en los perfiles nativos y Flatpak del navegador seleccionado, incluso si el proceso tiene EUID 0. Tetragon compara la ruta observada en el momento de ejecución. Las rutas pueden variar entre paquetes o coincidir en distintos entornos aislados. No acreditan la identidad ni la firma de la aplicación. Evita autorizar intérpretes de propósito general.

El escudo comprueba aperturas, incluidas las de escritura, de nombres concretos como `cookies.sqlite`, `Cookies`, `Login Data`, `key4.db` y `logins.json`. La lista completa figura en `BROWSER_FILES` en `crates/aegis-core/src/edr/templates.rs`. Quedan fuera nombres variables de sesión, perfiles personalizados fuera de los prefijos y descriptores ya abiertos. SIGKILL puede interrumpir procesos con trabajo pendiente. Un atacante con control del kernel o del servicio de seguridad puede alterar la protección.

Desde la CLI se puede consultar el modo guardado o generar una vista previa. Estos comandos no aplican cambios.

```bash
aegisctl edr browser-shield
aegisctl edr browser-shield --mode protect --allow firefox=/app/lib/firefox/firefox-bin
aegisctl edr browser-shield --mode strict --allow firefox=/app/lib/firefox/firefox-bin --allow chromium=/app/chromium/chrome
```

Solo después de comprobar todas las rutas, añade `--apply` a una vista previa para reemplazar la configuración completa. Ejecuta la CLI como usuario normal. Aegis solicita autenticación, instala la política independiente en `/etc/aegis/tetragon/aegis-browser-shield.yaml`, reinicia el sensor y comprueba su carga. Si falla intenta recuperar el archivo anterior y reiniciar el servicio. Se ha validado con el contenedor de Aegis y Tetragon v1.8.0. El modo guardado describe el archivo en disco, incluso si el sensor se detiene después.

Para retirar el escudo y sus listas usa **Monitorizar** o `aegisctl edr browser-shield --mode monitor --apply`. Las reglas generales, los bloqueos individuales configurados en la política base y las reglas de auditd son independientes. Ignorar el nombre de un proceso en las notificaciones no evita el bloqueo.

### Avisos por accesos del propio navegador

En Proteger y Estricto, Aegis omite los avisos rutinarios cuando coinciden el usuario de la sesión, la ruta conocida del navegador autorizada en la política instalada y un perfil de ese mismo navegador. Por ejemplo, Chromium puede abrir su propio `Cookies-journal` sin generar un aviso. El nombre `chrome` por sí solo no concede esa excepción. Los accesos de root, los bloqueos y los accesos a perfiles de otro navegador quedan fuera de este filtro.

El filtro se aplica al preparar las alertas. Tetragon conserva los eventos originales. La vista en vivo descarta los eventos fechados antes del arranque actual cuando se conoce la hora de arranque. Las notificaciones ya guardadas permanecen en el historial.
