# Configuración de Aegis

Aegis empieza con sus valores predeterminados y aplica, por orden, los archivos
`/etc/aegis/aegis.toml` y `~/.config/aegis/aegis.toml`. Ambos son opcionales.
Cada clave reemplaza el valor de la capa anterior. Las listas se sustituyen
completas y una lista vacía elimina los elementos heredados.

Para cambiar solo el nombre mostrado y conservar los demás ajustes de la
distribución, basta con añadir esta línea al archivo de usuario.

```toml
distro_name = "Mi escritorio"
```

[El archivo de ejemplo](../aegis.toml.example) muestra las opciones habituales.
Copiarlo entero sustituye todos los campos que contiene.

## Comprobar la configuración

```bash
aegisctl config check
aegisctl config check --json
```

El comando lee los dos archivos sin modificarlos. Devuelve 0 si no encuentra
incidencias y 1 si hay algún diagnóstico. La salida JSON contiene `applied`
con las rutas aplicadas y `diagnostics` con las rutas y los mensajes.
Los valores de los ajustes se omiten.

- Una clave desconocida genera un aviso. Las demás claves válidas se aplican.
- Si falla la lectura, el TOML es inválido o un campo tiene un tipo o rango
  incorrecto, Aegis omite ese archivo y continúa con la siguiente capa.
- `refresh_interval_secs` debe ser positivo y `warp_endpoint_port` debe estar
  entre 1 y 65535. `distro_name`, `warp_interface` y, si se especifica,
  `vault_monitor_json` deben contener algún carácter distinto de un espacio.
- `vault_mount_clean_builtin` (por defecto `true`) habilita la limpieza segura
  de archivos conocidos de integradores de escritorio (como
  `plasma-browser-integration` de KDE) cuando son lo único presente en un punto
  de montaje Flatpak cerrado. Puedes añadir reglas adicionales con bloques
  `[[vault_mount_ignore_rules]]` (`app_ids`, `relative_path`, `content_markers`
  y `max_bytes` entre 1 y 1048576). Si aparece cualquier archivo no reconocido
  o enlace simbólico, Aegis conserva el diálogo de recuperación sin borrar nada.

La comprobación valida los archivos locales. No comprueba la disponibilidad
de servicios ni de los recursos indicados. GTK muestra un aviso al abrir la
ventana si hay incidencias. Reinicia la aplicación después de corregirlas.
