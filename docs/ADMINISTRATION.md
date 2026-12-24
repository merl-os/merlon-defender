# Administración de Aegis

El perfil `user` funciona sin instalar componentes de sistema. Para aplicar cambios de red, protección del kernel, auditoría o aprovisionamiento desde los perfiles `recommended` y `full`, instala el paquete de administración de la misma versión en la imagen o el sistema. Las consultas y las operaciones de las bóvedas se ejecutan con tu cuenta.

## Construcción y despliegue

El administrador de la distribución debe partir de fuentes revisadas y un entorno de compilación de confianza. En Fedora, estos comandos generan un RPM sin instalarlo.

```sh
./scripts/dev-container.sh rpm
rpm -qplv target/rpm/aegis-admin-*.rpm
```

| Paquete | Contenido |
| --- | --- |
| `aegis` | Las aplicaciones, los menús de Dolphin y la unidad del vigilante, para todas las cuentas |
| `aegis-admin` | Lo que necesita privilegios: es el de la tabla de abajo |
| `aegis-defaults` | Para la imagen de una distribución: activa el vigilante en todas las cuentas y trae la protección del kernel, la MAC aleatoria en la Wi-Fi y los valores de privacidad |

El paquete local no está firmado. Para distribuirlo, verifica y firma el artefacto con el procedimiento habitual de tu distribución. En Fedora Atomic se puede integrar en la imagen del sistema. Con otros empaquetadores se usan las mismas rutas y permisos de la tabla.

| Ruta | Permisos | Contenido |
| --- | --- | --- |
| `/usr/libexec/aegis-admin` | root, 0755 | Asistente de una sola operación |
| `/usr/libexec/aegis-edr-bridge` | root, 0755 | Servicio de lectura del registro de Tetragon |
| `/usr/share/polkit-1/actions/io.github.catunlock.aegis.policy` | root, 0644 | Salida de `aegis-admin --print-policy` |

La instalación de usuario nunca copia programas a esas rutas. Si falta el asistente, el instalador avisa antes de modificar el escritorio. La actualización del paquete conserva las unidades existentes. Para migrar un puente anterior, vuelve a aplicar la política de Tetragon desde Aegis y comprueba la unidad con `systemctl cat aegis-edr-bridge.service`.

## Autorización y límites

La interfaz usa las anotaciones de [pkexec](https://polkit.pages.freedesktop.org/polkit/pkexec.1.html) para asociar cada operación con su propio mensaje. Se solicita autenticación de administrador en una sesión local activa. Se pide en cada operación, salvo en los ajustes de DNS: el botón «Desbloquear» de la barra de título los habilita unos minutos, solo para el proceso de Aegis que lo pidió, y «Bloquear» retira el permiso al momento. La CLI permite usar sudo. El asistente exige coincidencia entre la acción y la solicitud recibida por la entrada estándar. Reconstruye las rutas, los archivos y los comandos a partir de las opciones admitidas. La identidad de la cuenta se consulta mediante el UID de Polkit o sudo. La fase de sistema del aprovisionamiento lee exclusivamente `/etc/aegis/aegis.toml`.

El plan de cambios de DNS, OpenSnitch, excepciones CIDR, auditoría y ajustes de arranque verifica los archivos antes y después de publicarlos. Conserva los originales durante la operación y los repone si falla la aplicación. Si detecta una edición posterior, conserva la copia y avisa para que puedas revisarla. Es una reversión ante errores detectados durante la ejecución. Un apagado inesperado o la modificación de un parámetro del kernel en memoria puede requerir intervención. El estado del servicio DNS y de la API local se comprueba sin consultar dominios externos.
