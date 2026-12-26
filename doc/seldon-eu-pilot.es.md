# Seldon y la revisión europea de XNA

> **Pregunta para el despacho y el operador.** Si un cliente identificado puede acreditar un pago y abrir su cuenta privada a revisión, pero no puede revelar el historial de titulares anteriores, ¿en qué condiciones se podría admitir XNA a negociación, custodiarlo y tramitar transferencias en la UE?

## Qué se ha ensayado

Neurai ha probado una versión experimental en regtest y en una cadena privada con los parámetros de testnet. En esta última, Seldon se activa en el bloque 10. La activación en mainnet es independiente de Positronic y sigue sin fecha. Este documento describe pruebas locales con fondos ficticios. Quedan pendientes el despliegue público, la auditoría criptográfica independiente y el dictamen jurídico.

El exchange puede seguir emitiendo direcciones Legacy P2PKH. Los nodos rechazan depósitos directos en Seldon desde esas direcciones y retiradas directas hacia ellas. La regla también se aplica a particulares. Una transferencia transparente posterior sí puede pagar al exchange. P2SH y AuthScript v1, v2 y v3 admiten operaciones directas con el pool.

## Cómo funciona una dirección SLA1

1. **Recepción.** B ejecuta `getnewprivateaddress` en la cartera de pruebas. Cada llamada reserva una cuenta, hasta un máximo de 64. La dirección privada empieza por `xsel534c4131` y tiene 2.596 caracteres. B comparte la dirección completa con A y ambos la confirman por un canal de confianza.
2. **Envío privado.** A utiliza `privatesend` o la opción de envío privado de Qt. La cartera comprueba el identificador `SLA1`, la red, la suma de comprobación y los datos del destinatario. Una dirección válida por sí sola no identifica a una persona.
3. **Comprobación de un pago.** Tras la confirmación, A puede obtener un justificante con `getprivatepaymentproof`. El revisor usa `verifyprivatepaymentproof` con la dirección de B, el importe, la transacción, la altura y la prueba. Para ello no necesita una clave de auditoría.
4. **Revisión de una cuenta.** Si A decide abrir su cuenta a revisión, el revisor importa la clave de lectura con `importprivateviewkey` y proporciona la dirección de A obtenida por separado. El nodo comprueba que la clave corresponde a esa dirección. El tipo de clave determina qué actividad puede consultar.

El identificador `SLA1` interviene en la derivación de las claves. Para repetir el ensayo, hay que generar las direcciones con esta compilación y volver a exportar las claves de prueba que se vayan a utilizar. Editar el prefijo de una dirección de laboratorio no la convierte. La [guía técnica](../contrib/privacypool/seldon/README.md#sla1-private-addresses) describe el formato completo.

## Qué puede verificar un tercero

| Evidencia | Resultado de la comprobación | Límite |
|---|---|---|
| Comprobante de un pago | El revisor contrasta el destinatario, el importe y la primera salida privada con un bloque confirmado. Si alguno cambia, la comprobación falla. | El comprobante se puede copiar y reutilizar. Por sí solo no identifica al pagador ni acredita que una persona recibió los fondos. |
| Clave de ingresos | El lector encuentra las notas recibidas en una cuenta, incluido el cambio. | No determina qué notas se gastaron. La suma de los ingresos puede superar el saldo. |
| Clave de auditoría | Permite vincular notas a sus gastos y leer las copias de pagos salientes de la cartera compatible. El lector funciona sin cartera de gasto. | La cobertura se limita a la cuenta compartida. Una cartera personalizada puede dejar datos ilegibles. |
| Informe de periodo | Muestra saldos, importes, referencias y bloque de cierre. Otro lector autorizado puede repetir la consulta. | El JSON es editable. Requiere contraste independiente. Un periodo corto no limita el alcance de una clave copiada. |

**Precaución para la prueba.** Emplear cuentas desechables y datos sintéticos. No entregar claves reales al despacho. Una clave exportada revela actividad pasada y futura de la cuenta. Cerrar la sesión local no revoca otras copias.

---

# Caso práctico y consulta al despacho

> **Caso para evaluar.** B recibe un pago privado de A y luego envía XNA al exchange desde autocustodia. El operador conoce a B y comprueba su pago. A no comparte sus claves. ¿Qué elementos faltan para decidir sobre el abono y sobre la admisión del activo?

## Cómo interpretar las cifras

1. A deposita 1 XNA en Seldon desde una salida de 1,1 XNA. La comisión es de 0,1 XNA.
2. A gasta la nota de 1 XNA. El pago privado a B es de 0,3 XNA, el cambio de A es de 0,6 y la comisión es de 0,1. El informe de A muestra 1,6 XNA de ingresos acumulados, incluido el cambio, y 1 XNA en notas gastadas. El saldo es de 0,6 XNA.
3. B retira 0,2 XNA a su propia dirección ECDSA v3 y paga 0,1 XNA de comisión. El saldo privado de B queda a cero. La retirada directa al exchange Legacy está bloqueada.
4. Si B realiza un pago transparente posterior, el exchange puede comprobar que ese pago gasta la retirada. Sigue sin conocer por ese hecho quiénes intervinieron antes del ingreso en la cuenta de B.

## Cuestiones para una opinión por escrito

- **Admisión.** A la luz del [artículo 76.3 de MiCA](https://www.esma.europa.eu/publications-and-data/interactive-single-rulebook/mica/article-76-operation-trading-platform-crypto), ¿cómo se califica la privacidad opcional? ¿Qué titulares y qué extensión del historial debe poder identificar la plataforma? ¿Basta la colaboración voluntaria de un titular? Examinar también la continuidad de activos ya admitidos.
- **Custodia y cuentas.** Revisar por separado los artículos 2, 79 y 90 del [Reglamento 2024/1624](https://eur-lex.europa.eu/eli/reg/2024/1624/oj/eng/pdf). Valorar el caso de un operador que solo ofrece cuentas transparentes y la recepción indirecta de fondos del pool.
- **Transferencias.** Aplicar al caso las [directrices de la ABE sobre la norma de viaje](https://www.eba.europa.eu/sites/default/files/2024-07/6de6e9b9-0ed9-49cd-985d-c0834b5b4356/Travel%20Rule%20Guidelines.pdf). Determinar cómo verificar la autocustodia, qué información intercambiar fuera de la cadena y cuándo investigar, suspender o rechazar.
- **Datos personales.** ¿En qué supuesto sería proporcionado solicitar una clave permanente en lugar de un comprobante puntual? Definir finalidad, acceso, conservación y respuesta ante una copia no autorizada.

**Resultado solicitado.** Una conclusión por servicio, jurisdicción y fecha de aplicación. Indicar evidencias aceptables, datos que faltan, condiciones de exclusión y necesidad de consulta al supervisor. El equipo técnico debe evaluar por separado los riesgos del nuevo protocolo.
