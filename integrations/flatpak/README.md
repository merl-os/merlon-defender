# Apertura bajo demanda en Flatpak 1.18.6

Parche experimental para el cliente y la biblioteca de Flatpak 1.18.6
(`7a986ba376d9e2fd8857b0afcdf5d171ef733b1f`). Requiere compilar Flatpak.
El paquete oficial de Fedora no incluye este cambio.

Desde la raíz de Aegis con un árbol limpio de esa versión en `$src` se puede
preparar la compilación con estas órdenes.

```sh
bash integrations/flatpak/test.sh
git -C "$src" apply --check "$PWD/integrations/flatpak/flatpak-1.18.6.patch"
git -C "$src" apply "$PWD/integrations/flatpak/flatpak-1.18.6.patch"
cp integrations/flatpak/aegis-preflight.h "$src/common/"
meson setup "$src/build" "$src" --prefix=/usr \
  -Dsystem_bubblewrap=/usr/bin/bwrap -Dsystem_dbus_proxy=/usr/bin/xdg-dbus-proxy
ninja -C "$src/build" app/flatpak
"$src/build/app/flatpak" --aegis-vault-api
```

La prueba del componente requiere un usuario sin privilegios, un compilador C
y las cabeceras de GIO. Para distribuir el cambio hay que mantener el cliente
y libflatpak en la misma versión parcheada y volver a probar cada actualización.

## Funcionamiento y límites

- Se consulta la carpeta `~/.local/share/plasma-vault/flatpak-ID.enc`
  antes de migrar o crear los datos. Si está ausente se sigue el flujo normal.
  Mantén el almacenamiento cifrado disponible. La ausencia de la carpeta
  no permite distinguir una bóveda perdida de una aplicación sin cifrar.
- Para una bóveda existente se espera a que `~/.local/bin/aegisctl vault
  prepare-flatpak ID` compruebe el registro y el montaje. Si falla, se
  interrumpe el lanzamiento. Solo se pasa el identificador de la app.
- Aegis omite la creación de lanzadores al detectar la respuesta
  `aegis-vault-v1` de `/usr/bin/flatpak --aegis-vault-api`. Conserva los
  lanzadores anteriores. Antes de volver a un cliente sin parche hay que
  restaurar la apertura desde el lanzador para las nuevas bóvedas.
- El cifrado cubre `~/.var/app/ID`. Las instalaciones de usuario y sistema
  del mismo ID comparten esos datos. Los archivos externos permanecen fuera.
  La comprobación ocurre al lanzar la aplicación. No garantiza que el montaje
  siga presente si se desmonta después, ni controla procesos ya arrancados.
