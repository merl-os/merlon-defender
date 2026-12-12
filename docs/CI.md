# Comprobaciones de integración continua

El flujo de GitHub Actions comprueba la sintaxis de los scripts de instalación,
desarrollo y pruebas de contenedores. También revisa espacios en blanco,
formato de Rust, compilación, Clippy, pruebas y binarios de distribución.

## Reproducir las comprobaciones

Desde la raíz del repositorio, con Rust estable, Clippy, rustfmt, Python 3,
Git y las dependencias nativas de la aplicación instaladas, ejecuta cada
comando en el entorno de desarrollo.

```bash
git diff --check HEAD
python3 scripts/check-rustfmt.py HEAD
cargo check --workspace --all-targets --locked
cargo clippy --workspace --all-targets --locked --no-deps -- -D clippy::correctness -D clippy::suspicious
cargo test --workspace --locked
cargo build --release --locked -p aegisctl
bash tests/containers/check-cli-regressions.sh target/release/aegisctl
```

El comprobador de formato compara con el commit indicado. Con `HEAD` revisa
los cambios locales en archivos que Git ya conoce. Añade los archivos nuevos
al índice para incluirlos. Cada archivo nuevo se comprueba completo. En
archivos existentes se señalan las diferencias de rustfmt que afectan a
líneas añadidas o modificadas. El comprobador no escribe en el proyecto.

En las solicitudes de cambios se compara con el commit de destino. En los
envíos se usa el commit anterior del evento. Si esa referencia no está
disponible, se usa el padre de HEAD. Para ramas anteriores a la adopción
del comprobador, el formato se exige desde el commit que lo incorpora.
`cargo fmt --all -- --check` permite consultar el estado de todo el proyecto.

Los diagnósticos de Clippy de las categorías `correctness` y `suspicious`
bloquean la compilación. Los demás avisos conservan su nivel normal.

La prueba de regresión de la CLI usa un directorio de usuario temporal.
Verifica la configuración de ejemplo, el código de salida y la omisión de
valores en los diagnósticos JSON, y la conservación de informes existentes
cuando se solicita un escudo desconocido.
