# Abrir bóvedas con el llavero del escritorio

En **Bóvedas → Cartera y acceso**, inicializa tu cartera de Aegis si aún no existe. Pulsa **Vincular** e introduce la clave maestra de Aegis en la ventana local. Aegis verifica la clave antes de guardarla en la colección predeterminada de Secret Service. Otras aplicaciones con permiso de lectura en esa colección podrían acceder a la clave.

Al abrir una bóveda vinculada, Aegis consulta el llavero si la sesión gráfica local está activa y desbloqueada. Se requiere que logind y el servicio de bloqueo de pantalla confirmen ese estado. Si el llavero está cerrado, la comprobación falla o la clave ha cambiado, sigue disponible la apertura manual. Una contraseña explícita en la CLI tiene prioridad.

Por defecto se abre cada bóveda bajo demanda. Para abrir algunas al volver al escritorio, expande **Abrir al desbloquear la sesión** y activa las que necesites. La selección se guarda en `~/.config/vault-autolock.json` sin claves. Desvincular la cartera borra esa selección.

El monitor `aegis-watchd` escucha el paso de pantalla bloqueada a desbloqueada en KDE. Al iniciar el monitor o iniciar sesión no se abren bóvedas. Si cierras una manualmente, se mantiene cerrada hasta el siguiente desbloqueo. Para el montaje automático se requiere una bóveda gocryptfs registrada por Aegis, con la ubicación prevista de Plasma y un destino vacío. Si el llavero está cerrado o el destino está ocupado, el monitor omite la apertura y muestra un aviso sin solicitar contraseñas.

Bloquear la pantalla no fuerza el desmontaje de aplicaciones en uso. El autocierre de las bóvedas ya montadas sigue su propia configuración. Las operaciones de descifrado permanente y cambio de contraseña conservan la confirmación manual.

Para retirar la copia del llavero, usa **Desvincular**. Si cambias la clave maestra, desvincula y vuelve a vincular la cartera con la nueva clave. Si el proveedor de Secret Service no está disponible, utiliza su gestor de contraseñas para eliminar la entrada «Aegis · Bóvedas».

## Comprobar la apertura

Selecciona una bóveda cerrada, bloquea y desbloquea el escritorio y actualiza **Bóvedas**. El apartado **Abrir al desbloquear la sesión** muestra la hora del último intento y el número de bóvedas abiertas, ya abiertas y pendientes. El resumen se guarda en `$XDG_RUNTIME_DIR/aegis-vault-unlock.json` durante la sesión, sin nombres ni rutas de bóvedas. Si no has seleccionado ninguna, el monitor no intenta abrirlas.
