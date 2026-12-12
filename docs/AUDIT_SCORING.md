# Puntuación y cobertura de auditoría

La cobertura mide cuántas comprobaciones aplicables se pudieron evaluar.
Por ejemplo, con ocho resultados conocidos, uno desconocido, un error y dos
comprobaciones no aplicables, la cobertura es 8/10.

En JSON, el objeto `coverage` contiene `evaluated`, `unknown`, `errors` y
`not_applicable`. El denominador suma los tres primeros campos. Una cobertura
de 0/0 indica que no hay comprobaciones aplicables.

Cada escudo calcula una media ponderada de los resultados conocidos.
OK aporta 100 puntos, WARN aporta 50 y CRITICAL aporta 0. La puntuación
global promedia los escudos con puntuación, dando el mismo peso a cada uno.
Ambas medias se redondean al entero más cercano, con los empates hacia arriba.

Los campos JSON `overall_score` y `shields[].score` admiten un entero entre
0 y 100 o `null` cuando no hay resultados con peso positivo. Las vistas
muestran «—» en ese caso. Una puntuación de 100 con cobertura parcial
solo describe las comprobaciones que se pudieron evaluar.

## Estados y automatización

Los comandos `aegisctl status` y `aegisctl audit` usan el primer estado
presente de esta tabla, en orden de prioridad.

| Estado JSON | Significado | Código de salida |
| --- | --- | --- |
| critical | Hay un resultado crítico | 2 |
| warn | Hay una advertencia | 1 |
| error | Falló una comprobación | 3 |
| unknown | Faltan datos para evaluar una comprobación | 3 |
| ok | Las comprobaciones aplicables son satisfactorias | 0 |
| notapplicable | No hay comprobaciones aplicables | 3 |

Para detectar auditorías incompletas incluso cuando haya avisos o resultados
críticos, consulta también `coverage.errors` y `coverage.unknown`.

## Auditoría de un escudo

Con `aegisctl audit --shield network-dns`, el motor ejecuta únicamente el
escudo solicitado. La puntuación, la cobertura, el estado y el código de
salida corresponden a ese escudo en la terminal, en JSON y en Markdown.
El resumen adicional de BIOS se incluye en Markdown para la auditoría
completa y para `--shield hardware-firmware`.

Si el identificador es desconocido, el comando termina con código 64 antes
de iniciar la inspección o escribir el archivo indicado en `--output`.
Consulta los identificadores disponibles con `aegisctl audit --help`.
