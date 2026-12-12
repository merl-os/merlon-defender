# Apertura privada de un Flatpak

**Steam requiere el lanzador habitual con su bóveda cifrada.** Aegis ha desactivado su arranque privado. En las pruebas, el proceso auxiliar iniciado por el portal de Flatpak no pudo leer un archivo creado en el montaje privado. Los procesos del portal pueden crear datos sin cifrar en el escritorio. Evita la apertura privada de otras aplicaciones que dependan de este mecanismo.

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

### Criterio de compatibilidad con el portal

En una sesión D-Bus de prueba con un directorio personal desechable y el portal de documentos activo, ejecuta la siguiente comprobación dentro del Flatpak de prueba. Repite con el montaje privado. Nunca uses un perfil real para esta prueba.

```sh
touch "$XDG_DATA_HOME/aegis-probe"
flatpak-spawn -vv test -f "$XDG_DATA_HOME/aegis-probe"
```

Antes de habilitar Steam deben pasar ambos casos, el directorio del escritorio debe permanecer vacío en el caso privado y hay que verificar el cliente real y Proton. Ejecutar solo `flatpak-spawn -vv true` comprueba la creación del proceso, pero deja sin comprobar el acceso a la bóveda.
