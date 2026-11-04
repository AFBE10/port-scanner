# Uso Ético y Responsable

## 1. Propósito de la herramienta

Este escáner de puertos TCP es una herramienta de reconocimiento pensada
exclusivamente para:

- Auditorías de seguridad en redes propias.
- Laboratorios de pruebas y entornos controlados.
- Actividades educativas y de investigación con autorización.
- Diagnóstico y verificación de servicios en infraestructura administrada
  por el propio usuario.

La herramienta **no** está diseñada ni debe utilizarse para atacar,
explotar o comprometer sistemas de terceros.

## 2. Autorización explícita

Antes de ejecutar cualquier escaneo, asegúrate de contar con **autorización
expresa, previa y por escrito** del propietario o responsable de la red y de
los sistemas objetivo. Dicha autorización debe definir, como mínimo:

- Los rangos de direcciones IP y dominios incluidos.
- Los puertos o protocolos permitidos.
- La ventana temporal autorizada.
- Las técnicas permitidas (por ejemplo, escaneo TCP connect y banner
  grabbing pasivo).
- El contacto responsable del sistema durante las pruebas.

La ausencia de una negativa explícita **no constituye autorización**. El
hecho de que un servicio esté accesible desde Internet tampoco autoriza su
escaneo.

## 3. Usos permitidos

- Escanear hosts y redes de tu propiedad.
- Realizar pruebas en entornos de laboratorio aislados.
- Verificar la configuración de firewall y la exposición de servicios en
  infraestructura bajo tu responsabilidad.
- Ejecutar la herramienta dentro de un contrato de auditoría o un programa
  de bug bounty que permita expresamente esta actividad.

## 4. Usos prohibidos

Queda prohibido utilizar esta herramienta para:

- Escanear redes, dominios o servicios sin autorización.
- Realizar reconocimiento previo a un ataque o a una intrusión.
- Provocar denegación de servicio, saturación de recursos o interrupciones.
- Evadir controles de seguridad, firewalls o sistemas de detección.
- Recopilar información de terceros con fines ilícitos.
- Vulnerar la privacidad, el secreto de las comunicaciones o la protección
  de datos personales.
- Cualquier actividad contraria a la legislación aplicable.

## 5. Legalidad

El escaneo de puertos y la captura de banners pueden estar regulados por la
legislación de cada país. Dependiendo de la jurisdicción y del contexto,
una actividad no autorizada podría constituir una infracción penal o civil.

Es responsabilidad exclusiva del usuario conocer y cumplir las normas
aplicables, incluyendo, entre otras:

- Legislación sobre delitos informáticos.
- Normativa de protección de datos y privacidad.
- Normativa de telecomunicaciones.
- Términos de servicio de los proveedores de red o de cloud.

El autor del proyecto no ofrece asesoramiento jurídico y no se hace
responsable del uso indebido de la herramienta.

## 6. Buenas prácticas técnicas

- **Minimiza el impacto**: usa timeouts cortos, limita el número de hilos y
  evita escanear rangos completos sin necesidad.
- **Respeta el alcance**: no escanees direcciones fuera del rango
  autorizado.
- **Evita la carga innecesaria**: no repitas escaneos de forma masiva ni
  mantengas conexiones abiertas sin motivo.
- **Banner grabbing pasivo**: la herramienta no envía comandos ni
  payloads de explotación; solo intenta leer datos que el servicio envía
  por iniciativa propia.
- **Entornos de prueba**: siempre que sea posible, valida primero en
  laboratorios o redes aisladas.
- **Documenta la actividad**: conserva la autorización, el alcance y los
  resultados de las pruebas.

## 7. Manejo de la información

Los resultados de un escaneo pueden revelar información sensible sobre la
infraestructura: servicios expuestos, versiones, banners, direcciones IP o
nombres internos.

- Almacena los reportes en ubicaciones seguras y con acceso restringido.
- No publiques resultados sin la autorización del propietario.
- Elimina los datos cuando ya no sean necesarios.
- Cumple las políticas de retención y protección de datos aplicables.

## 8. Divulgación responsable de vulnerabilidades

Si durante una prueba autorizada detectas una vulnerabilidad:

1. No la explotes más allá de lo estrictamente necesario para confirmarla.
2. Notifica al propietario o al equipo de seguridad por un canal privado.
3. Aporta información suficiente para reproducir y corregir el problema.
4. No divulgues públicamente los detalles sin coordinación previa.

## 9. Limitación de responsabilidad

Esta herramienta se proporciona **“tal cual”**, sin garantías de ningún
tipo, expresas o implícitas. El autor no garantiza la exactitud de los
resultados ni la idoneidad para un propósito concreto.

En la máxima medida permitida por la ley, el autor no será responsable de
ningún daño directo, indirecto, incidental o consecuente derivado del uso
o la imposibilidad de uso de esta herramienta, incluidos daños a sistemas,
pérdida de datos, interrupciones de servicio o reclamaciones de terceros.

## 10. Aceptación

Al descargar, ejecutar o utilizar esta herramienta, aceptas que:

- Has leído y comprendido este documento.
- Cuentas con autorización para las actividades que vas a realizar.
- Asumes toda la responsabilidad por tus acciones y sus consecuencias.
- Cumplirás la legislación y las políticas aplicables.

Si no estás de acuerdo con estas condiciones, no utilices la herramienta.

---

Para información sobre la licencia del código, consulta el archivo
[LICENSE](LICENSE).
