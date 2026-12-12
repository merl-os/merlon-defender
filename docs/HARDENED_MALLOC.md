# Compilación opcional con hardened_malloc

En Linux x86_64 con glibc, este paquete enlaza directamente aegisctl, aegis-gtk y aegis-watchd con [hardened_malloc](https://github.com/GrapheneOS/hardened_malloc). Deja fuera aegis-run. No modifica LD_PRELOAD ni el cargador del sistema, por lo que los juegos lanzados como ejecutables independientes no heredan esta configuración.

Desde la raíz del proyecto, con las dependencias de desarrollo de Aegis y GTK, Rust, GCC, Make, Git con firma SSH, OpenSSH, tar y binutils disponibles, ejecuta lo siguiente.

```bash
git clone --branch 14 --depth 1 https://github.com/GrapheneOS/hardened_malloc.git ../hardened_malloc
cargo fetch --locked
bash scripts/build-hardened-aegis.sh ../hardened_malloc ../aegis-hardened
../aegis-hardened/bin/aegisctl --version
```

El directorio de salida debe ser nuevo. El script comprueba la firma de la etiqueta 14 y el identificador del commit, extrae el código de Git y compila sin optimizaciones específicas de la CPU. Se desactiva la extensión de operadores C++ new/delete por compatibilidad con el compilador usado en las pruebas. Cargo usa el perfil hardened y las dependencias descargadas previamente.

Conserva juntos los directorios bin y lib/aegis bajo un mismo prefijo privado. El script solo genera el paquete. Para actualizar una instalación, guarda primero una copia de los ejecutables, instala la biblioteca y su licencia antes de reemplazar los tres binarios y reinicia los procesos afectados. Una instalación convencional puede sustituir esos binarios y perder el enlace opcional.

Comprueba que libhardened_malloc.so sea la primera dependencia NEEDED de cada ejecutable con `readelf -d`. Para revertir el cambio, restaura los tres ejecutables originales y reinicia los procesos antes de retirar la biblioteca.
