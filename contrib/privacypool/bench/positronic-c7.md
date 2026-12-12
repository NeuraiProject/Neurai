# C7 en Positronic · Pruebas de arranque, rendimiento y privacidad

12 de diciembre de 2026 · Rama `positronic-upgrade-v1`, base `1337121`. Docker en Linux x86-64, sin red externa, con nodo local y carteras de regtest. El perfil sigue siendo **C7-XNA-TEST-v1**. Los cambios conservan los circuitos, los formatos publicados, la política de consenso y la altura de Positronic.

## Arranque del servicio

1. Si la instancia ya existe, conservar su identidad y su salida de nacimiento. Desplegar otra instancia separaría la liquidez y el conjunto de usuarios entre dos pools. Para arrancar otro servidor de lectura basta con indexar la instancia existente.
2. Para una instancia nueva de pruebas, ejecutar [la comprobación previa](../privacy-c7/README.md#contract-keys-and-deployment) con la plantilla publicada, un nombre disponible y, si están instalados, los archivos de prueba. Verificar los resultados de `report.json`. En el ensayo se comprobaron doce archivos WASM y zkey y se rechazó una plantilla alterada antes de la emisión. El saldo, la mempool y la altura permanecieron iguales.
3. En el despliegue, confirmar la raíz no reemitible y UNIQUE. Usar el cambio de la emisión si llega a 2 XNA. Sin ese cambio se conserva el pago de financiación independiente, probado también en regtest forzando la selección de esa rama. Verificar el importe de la comisión, la salida 0 del contrato y la quema del token de control en la salida 1. Ante un fallo tras la emisión, revisar los txids del informe antes de reintentar.
4. Separar el nodo de lectura de la cartera que crea el pool. El fichero generado `pool-index.conf` contiene solo las opciones de índices. Comprobar `txindex`, `spentindex` y la salida exacta de `privacypoolindex` en la red elegida. Reconstruir los índices si el directorio preexistente lo requiere. Tras el reinicio consultar `getprivacypoolinfo`, `getprivacypoolchunks` y la cola compacta de `getprivacypoolupdates`. En el arranque desde cero se obtuvo una lista vacía válida.
5. Servir únicamente lecturas públicas a clientes remotos mediante una interfaz separada del RPC administrativo. Mantener el descifrado en el cliente. Pedir intervalos comunes de historial sin enviar direcciones, claves de visualización ni consultas distintas según el resultado de descifrar una nota. Limitar registros de IP, cursores y tiempos por usuario. El tamaño y la frecuencia de las consultas también tienen consecuencias para la privacidad.

## Mediciones

Se alternaron tres rondas de la base y tres de la versión final. Cada ronda creó cinco pools distintos, con la activación de regtest en 400 y el ensayo desde el bloque 500. Se informa la mediana de las medianas de cada ronda. Los tiempos de nacimiento incluyen procesos Python, RPC y minería local, sin la comprobación opcional del directorio de archivos. La reducción de un bloque de espera es más representativa para una red pública que los milisegundos de regtest.

| Operación | Base | Revisada |
| --- | ---: | ---: |
| Transacciones y bloques hasta el nacimiento con cambio suficiente | 4 y 4 | 3 y 3 |
| Nacimiento | 310,45 ms | 272,15 ms |
| Construcción inicial del índice y primer sellado | 25,00 ms | 23,71 ms |
| 400 lecturas en serie, tiempo de pared | 711 ms | 365 ms |
| 400 lecturas en serie, CPU del nodo | 680 ms | 340 ms |
| 400 lecturas con cuatro clientes, tiempo de pared | 187 ms | 101 ms |
| 400 lecturas con cuatro clientes, CPU del nodo | 650 ms | 290 ms |
| Pico RSS del nodo durante la ronda completa | 149 028 KiB | 151 676 KiB |

El historial del ensayo de lectura es un hilo sintético independiente de 1 024 transiciones confirmadas con 150 confirmaciones de la última. Se comprobaron los bytes y SHA-256 de ambas partes. Las lecturas alternaron estado y registros. La caché LRU retiene hasta 8 MiB de cadenas hexadecimales públicas, además de la sobrecarga de objetos y respuestas en curso. Los accesos pasan por las comprobaciones de cadena y profundidad incluso con acierto. Los resultados del primer sellado son variables y no establecen una mejora en frío. Falta medir con muchos segmentos distintos, una base de datos fría y clientes móviles por WAN.

| Forma de leer esas 1 024 transiciones | Volumen | Peticiones de datos |
| --- | ---: | ---: |
| JSON completo | 46 349 183 bytes aprox. | 12 |
| JSON sin repetir witness | 23 624 827 bytes aprox. | 12 |
| JSON compacto | 727 409 bytes aprox. | 2 |
| Partes selladas una vez decodificadas | 95 487 + 206 388 bytes binarios | 2 |

El RPC devuelve las partes selladas en hexadecimal. El tamaño binario excluye esa codificación y la consulta del listado. Estos formatos ya existían en la base. La mejora de esta revisión consiste en reutilizar las partes verificadas y evitar leer y codificar las 1 024 filas en cada petición repetida.

### Cartera y pruebas Groth16

En siete comparaciones alternadas, 9 000 intentos de escaneo de notas ajenas pasaron de 308 a 279 ms de mediana, repitiendo nueve vectores. La multiplicación Ristretto valida el punto una sola vez. Se deriva la clave de cifrado únicamente si procede comprobar el registro. Las pruebas negativas conservan sus motivos de rechazo. La búsqueda de predecesores de compromisos y nullifiers usa un mapa ordenado en vez del recorrido lineal. Se contrastó la raíz resultante con la anterior. La creación del árbol y la copia del estado aún tienen otros costes.

Medianas de tres ejecuciones locales de las fases criptográficas, con los archivos de prueba verificados. Los tiempos excluyen lectura inicial, preparación, firma, red y confirmación.

| Operación | Testigo WASM | Generación | Verificación |
| --- | ---: | ---: | ---: |
| Depósito | 678 ms | 273 ms | 4,3 ms |
| Transferencia T2 | 1 773 ms | 679 ms | 5,2 ms |
| Retirada parcial | 1 432 ms | 662 ms | 4,6 ms |

En un ensayo adicional con un adaptador temporal de regtest, el nodo aceptó un depósito de 400 XNA con comisión de 0,1. A esa tarifa rechazó T2 y la retirada por política de retransmisión. Con 0,2 aceptó depósito, T2 y retirada en las pruebas de admisión, con 6 780, 14 020 y 10 080 vbytes respectivamente. Se confirmó T2 y se rechazó la retirada incompatible por falta de entradas. Tras invalidar el bloque, el historial volvió a una transición. Tras reiniciar sin persistencia de mempool se confirmó la retirada en la otra rama, se comprobó su txid en el historial compacto y se rechazó T2. La comisión aplicable depende de la política local y del trabajo de cada forma. Qt ya la comprueba antes de generar la prueba.

Los [comandos del benchmark](README.md#c7-service-startup) reproducen el despliegue, la medición del servidor, el escaneo y la prueba criptográfica local con reconstrucción de transacciones. El ensayo adicional de envío y cambio de rama se hizo solo en el contenedor. No se conectó el nodo a una red pública.

## Comparación y próximos pasos

- [Arquitectura de lightwalletd](https://raw.githubusercontent.com/zcash/lightwalletd/master/docs/architecture.md). Conviene separar ingestión y lectura. Para C7, publicar por hash las dos partes selladas y refrescar la cola reciente desde un cursor verificado. El cliente debe comprobar la continuidad y contrastar el estado final con su ancla de cadena. Un servidor puede ocultar datos aunque los hashes que entregue sean coherentes.
- [Recuperación ante reorganizaciones en Zcash](https://docs.rs/zcash_client_backend/latest/zcash_client_backend/data_api/trait.WalletWrite.html). Se comprueba que la punta capturada sigue activa y se descarta la recuperación anterior al reproducir la cadena. La siguiente mejora sería guardar puntos de control autenticados y cifrados, con altura y hash, y probar retroceso y recuperación desde semilla. Una fecha de creación de cuenta permite omitir descifrado antiguo únicamente si el estado público se reconstruye o valida por otra vía.
- [ZIP 212](https://zips.z.cash/zip-0212), [descifrado por lotes de Zcash](https://docs.rs/zcash_note_encryption/latest/zcash_note_encryption/index.html) y [etiquetas de vista en Monero](https://github.com/monero-project/monero/blob/master/src/cryptonote_basic/cryptonote_format_utils.cpp). Mantener la comprobación de la clave efímera derivada y utilizar la etiqueta solo como filtro. El siguiente ensayo debe comparar lotes en ARM con notas propias, ajenas y etiquetas coincidentes, comprobando batería, memoria y ausencia de filtraciones por consultas selectivas.
- [Halo 2 en Zcash](https://electriccoin.co/blog/ecc-releases-code-for-halo-2/) elimina la necesidad de una ceremonia de parámetros de confianza para ese sistema. Una migración de C7 requeriría evaluar circuitos, verificador, costes, formato y compatibilidad. La prioridad medible es acelerar el testigo WASM local conservando las señales públicas y la verificación. Evitar enviar secretos a un proveedor de pruebas.
- Para producción quedan pendientes la auditoría de circuitos y contrato, la procedencia de parámetros Groth16 y claves de producción, un manifiesto de mainnet verificable por canales independientes y pruebas de recuperación, concurrencia de escritores y privacidad de metadatos. El estado único del pool serializa las actualizaciones. La velocidad de lectura medida aquí no indica capacidad de escritura ni tamaño del conjunto de anonimato.
