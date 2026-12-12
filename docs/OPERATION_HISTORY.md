# Historial local y recuperación

La sección Actividad muestra las diez últimas operaciones registradas. En la terminal
puedes consultar las últimas 30 o elegir un límite de hasta 200.

```bash
aegisctl history
aegisctl history --limit 10 --json
```

El historial recoge las acciones de GTK que devuelven un resultado de operación,
las acciones rápidas de la CLI y las operaciones compatibles de DNS, VPN,
OpenSnitch, servicios, EDR, cartera, bóvedas y privacidad. No cubre todas las
modificaciones del sistema, el instalador ni los cambios realizados fuera de Aegis.

Cada entrada contiene la hora UTC, el origen, la categoría y el resultado.
El archivo se guarda con permisos 0600 en `$XDG_STATE_HOME/aegis/history.json`
o, por defecto, en `~/.local/state/aegis/history.json`. Si falla la escritura,
Aegis avisa por la salida de error y conserva el resultado de la operación.

## Deshacer un cambio de temporizador

`aegisctl privacy undo` revierte el último cambio efectivo realizado con
`aegisctl privacy clipboard` o `aegisctl privacy bluetooth-auto-off`.
Los dos temporizadores comparten un único nivel de recuperación.

La copia privada `~/.config/aegis/privacy.undo.json` contiene el texto anterior
y el aplicado de `privacy.toml`, incluidos los comentarios y campos adicionales.
Está separada del historial. Si el archivo actual difiere del aplicado, Aegis
interrumpe la restauración. Si antes no existía, deshacer retira el archivo
creado. Tras restaurar, Aegis elimina la copia. Esta función no recupera
contenido del portapapeles ni cambia el estado de encendido de Bluetooth.
