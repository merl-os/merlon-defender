# Abrir bóvedas con el llavero del escritorio

En **Bóvedas → Cartera y acceso**, inicializa tu cartera de Aegis si aún no existe. Pulsa **Vincular** e introduce la clave maestra de Aegis en la ventana local. Aegis verifica la clave antes de guardarla en la colección predeterminada de Secret Service. Otras aplicaciones con permiso de lectura en esa colección podrían acceder a la clave.

Al abrir una bóveda vinculada, Aegis consulta el llavero si la sesión gráfica local está activa y desbloqueada. Se requiere que logind y el servicio de bloqueo de pantalla confirmen ese estado. Si el llavero está cerrado, la comprobación falla o la clave ha cambiado, sigue disponible la apertura manual. Una contraseña explícita en la CLI tiene prioridad.

La apertura se realiza bajo demanda. Desbloquear la pantalla no monta todas las bóvedas. El autocierre de las bóvedas ya montadas sigue su propia configuración. Las operaciones de descifrado permanente y cambio de contraseña conservan la confirmación manual.

Para retirar la copia del llavero, usa **Desvincular**. Si cambias la clave maestra, desvincula y vuelve a vincular la cartera con la nueva clave. Si el proveedor de Secret Service no está disponible, utiliza su gestor de contraseñas para eliminar la entrada «Aegis · Bóvedas».
