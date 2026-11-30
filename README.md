# Wireshark – Amenazas y ataques

Informe de la actividad M0378T1A1
Módulo 0378 – Seguridad y Alta Disponibilidad · Ciclo ASIX 2º

**Alumno:** Valentín Lago Valdez
**Herramienta:** Wireshark 4.6.4

## 1. La consigna

La actividad pide seguir una serie de tutoriales de Palo Alto Networks (Unit 42) sobre el uso de Wireshark y entregar un informe técnico con lo aprendido y con pantallazos. El enunciado original está en la carpeta `consigna` (M0378T1A1-wireshark.docx). Los tutoriales son seis:

1. Personalizar la vista de columnas de Wireshark.
2. Usar expresiones de filtro de visualización.
3. Identificar hosts y usuarios dentro de un pcap.
4. Exportar objetos de un pcap.
5. Descifrar tráfico HTTPS.
6. Examinar infecciones de Trickbot.

Los tutoriales 5 y 6 no traían capturas ni pcaps en la carpeta que me pasaron, así que por ahora quedan documentados como pendientes al final del informe.

## 2. Cómo está organizada la carpeta

- `consigna` – el enunciado en .docx.
- `perfil-wireshark` – el perfil de Wireshark que exporté (preferences, etc.).
- `screenshots/parte1` a `screenshots/parte4` – los pantallazos y los objetos exportados.
- `README.md` – este informe.

## 3. Tutorial 1 – Personalizar las columnas

Cambié las columnas de Wireshark para que el análisis fuera más rápido. Dejé estas: Time, Src, src port, Dst, Dst port, Host, Info, Protocol y Length. La más útil es "Host", porque resuelve el nombre de host a partir del HTTP (`http.host`) o del TLS SNI, y así ves a qué dominio se conecta el equipo sin abrir cada paquete. También oculté columnas que no usaba (`gui.column.hide: 2,3,8,9`) y puse la fuente Consolas.

![Vista final con las columnas personalizadas](screenshots/parte1/parte1-01.png)

En la imagen se ve la carpeta con el perfil Customized y la captura `wireshark-tutorial-column-setup.pcapng`, y a la derecha Wireshark ya con las columnas configuradas y un paquete DHCP seleccionado.

## 4. Tutorial 2 – Filtros de visualización

Guardé tres botones de filtro para reutilizarlos después:

- basic: `(http.request or tls.handshake.type eq 1) and !(ssdp)`
- basic+: `(http.request or tls.handshake.type eq 1 or (tcp.flags.syn eq 1 and tcp.flags.ack eq 0)) and !(ssdp)`
- basic+dns: `(http.request or tls.handshake.type eq 1 or (tcp.flags.syn eq 1 and tcp.flags.ack eq 0) or dns) and !(ssdp)`

La idea es mostrar solo lo que importa (peticiones HTTP, handshakes TLS, SYNs y DNS) y sacar el ruido de SSDP.

### Pantallazos

![Filtro http.request](screenshots/parte2/parte2-01.png)

Filtro `http.request`. Se ve un GET a `www.msftconnecttest.com` y varios `POST /luiz/five/fre.php HTTP/1.0` hacia 194.55.224.9. Ese POST repetido es un indicio de comunicación con un C2.

![Filtro dns && ip.addr && http.request](screenshots/parte2/parte2-02.png)

Filtro `dns && ip.addr && http.request`. Combina respuestas DNS con la petición maliciosa.

![Filtro basic: http o TLS sin SSDP](screenshots/parte2/parte2-03.png)

Filtro `(http.request or tls.handshake.type eq 1) and !(ssdp)`. Peticiones HTTP y Client Hello hacia dominios de Microsoft (events.data.microsoft.com, r.bing.com, msftconnecttest.com, etc.).

![Seguimiento TCP del POST sospechoso](screenshots/parte2/parte2-04.png)

Seguí la secuencia TCP (`tcp.stream eq 14`) del POST sospechoso y se ve la conversación completa con la respuesta 404.

![Creación del botón de filtro basic](screenshots/parte2/parte2-05.png)

Diálogo para crear el botón de filtro "basic".

![Los tres botones de filtro creados](screenshots/parte2/parte2-06.png)

Los tres botones ya creados en la barra de filtros.

![SYN hacia el C2 de Ave Maria RAT](screenshots/parte2/parte2-07.png)

Filtro `basic+dns` sobre la captura 3. Se ven SYN hacia 87.121.221.212:7888, que es el C2 de Ave Maria RAT / Warzone RAT.

![SYN a FTP y DNS de valvulasthermovalve.cl](screenshots/parte2/parte2-08.png)

Filtro `basic+dns` sobre la captura 4. SYN hacia 190.107.177.239:21 (FTP) y DNS para valvulasthermovalve.cl.

![Comandos FTP de exfiltración](screenshots/parte2/parte2-09.png)

Filtro `ftp.request.command or (ftp-data and tcp.seq eq 1)`. Comandos FTP (USER, PASS, STOR `PW_user1-DESKTOP-USERIPC_2023_08_15_14_20_53.html`) hacia 190.107.177.239:21. Es la exfiltración de un archivo por FTP.

![Filtro smtp or dns](screenshots/parte2/parte2-10.png)

Filtro `smtp or dns`. Se ve el servidor smtpeh6.arduba.it.

![Comandos SMTP del spambot](screenshots/parte2/parte2-11.png)

Filtro `smtp.req.command`. Comandos SMTP (EHLO, STARTTLS, AUTH PLAIN, MAIL FROM, varios RCPT TO, DATA). Con tantos destinatarios parece un spambot.

![Contenido del correo malicioso](screenshots/parte2/parte2-12.png)

Filtro `smtp.data.fragment`. Contenido del correo con las cabeceras en base64.

## 5. Indicadores de compromiso

De los pcaps salieron estos indicadores (capturas 13 y 14 de la parte 2):

![Indicadores de compromiso 1](screenshots/parte2/parte2-13.png)

- **Loki Bot** C2: `hxxp://194.55.224.[.]9/luiz/five/fre.php` (2023-08-15).
- **IcedID** C2 (2023-07-27): `vronadafarih[.]com` (HTTP), `magiketchnn[.]com` (HTTPS), `magizangomo[.]com` (HTTPS).
- **Ave Maria / Warzone RAT** C2: `87.121.221.[.]212:7888` (tcp://adaisreal.ddns[.]net:7888/). SHA256 `adfa401cdfaac06df0e529bc9d54b74ce9a28d4266a49edafa5b8e04e3b3594`, 604672 bytes. Es un EXE info stealer que exfiltra por FTP.

![Indicadores de compromiso 2](screenshots/parte2/parte2-14.png)

- **Servidor FTP de exfiltración**: `190.107.177.[.]239:21` (fxp://valvulasthermovalve[.]cl/). SHA256 `f24259e65a935722c36ab36f6e4429a1d0f04c0ac3600e4286cc717acc5b03d7`, 134140 bytes. Es un archivo OneNote (`Details-3922941.one`) que venía como adjunto en correos de Emotet (2023-03-16).

## 6. Tutorial 3 – Identificar hosts y usuarios

Con Wireshark se puede sacar de un pcap quién es el equipo y quién el usuario. Usé DHCP para la MAC, NBNS para el nombre del host, Kerberos (campo `CNameString`) para el usuario, y las cabeceras HTTP (User-Agent y Accept-Language) para el sistema operativo y el navegador.

### Pantallazos

![Tráfico del host hacia dominios de Apple](screenshots/parte3/parte3-01.png)

Filtro `basic` sobre la captura 1. Tráfico de 172.16.1.38 hacia dominios de Apple y www.pcapworkshop.net.

![DHCP Request/ACK](screenshots/parte3/parte3-02.png)

Filtro `dhcp`. DHCP Request/ACK. Se ve la MAC `Apple_04:a5:7b` y la IP pedida 172.16.1.38.

![NBNS con el nombre del host](screenshots/parte3/parte3-03.png)

Filtro `nbns`. NBNS con el nombre `JEREMIAHS<MBP>` (un MacBook).

![NBNS de un host Windows](screenshots/parte3/parte3-04.png)

Filtro `nbns` sobre la captura 2. NBNS con `Registration NB DESKTOP-...` (host Windows).

![User-Agent de Windows](screenshots/parte3/parte3-05.png)

Siguiendo la secuencia TCP (`tcp.stream eq 4`), el User-Agent indica Windows 10/11 + Chrome y Accept-Language en-US.

![User-Agent de Android](screenshots/parte3/parte3-06.png)

Seguimiento TCP en la captura 4. User-Agent con Android 13 y un Pixel 4a.

![User-Agent de iPhone](screenshots/parte3/parte3-07.png)

Seguimiento TCP en la captura 5. User-Agent con iPhone, iOS 16.5.1 y Safari.

![Kerberos CNameString como columna](screenshots/parte3/parte3-08.png)

Agregué el campo Kerberos `CNameString` como columna para ver el nombre de usuario.

![Filtro ldap contains CN=Users](screenshots/parte3/parte3-09.png)

Filtro `ldap contains "CN=Users"`. Tráfico LDAP al controlador de dominio.

![Filtro ip contains DESKTOP](screenshots/parte3/parte3-10.png)

Filtro `ip contains "DESKTOP-"`. Se ve el host DESKTOP-HSJD5R8.

![Búsqueda de un paquete por contenido](screenshots/parte3/parte3-11.png)

Búsqueda de "desktop-" dentro del paquete. Confirma DESKTOP-HSJD5R8.local.

## 7. Tutorial 4 – Exportar objetos

Con File → Export Objects extraje los objetos que se transfirieron en el pcap. Estos son los que quedaron en la carpeta `screenshots/parte4` (son los que GitHub puede mostrar; los binarios y la página de phishing se describen abajo pero no se subieron por ser contenido malicioso):

- `ncsi.txt`, `ncsi-1.txt`, `ncsi-2.txt`: contienen "Microsoft NCSI", la comprobación de conectividad de Windows. Podés verlo acá: [ncsi.txt](screenshots/parte4/ncsi.txt)

También se exportaron otros objetos que **no se incluyen en el repositorio** por ser contenido malicioso y no poder visualizarse en GitHub:

- `Invoice&MSO-Request.doc` (y sus copias): un .doc de 323072 bytes que parece un adjunto de correo malicioso (posible malware).
- Una página HTML que era un **login falso de PayPal**, o sea un phishing.

Ojo: estos archivos no hay que abrirlos fuera de una máquina aislada.

## 8. Lo que aprendí

Lo principal es que Wireshark, bien configurado, sirve para monitorizar y detectar actividad maliciosa en una red. Lo que más me llevo de la actividad:

- Personalizar las columnas, sobre todo la de Host, acelera muchísimo el análisis.
- Los filtros de visualización son la herramienta clave para aislar el tráfico malicioso; conviene guardarlos como botones.
- Las conexiones a puertos no estándar y los dominios raros son señales de un C2. El "Follow TCP Stream" sirve para ver el contenido de la comunicación.
- Se puede identificar el host (DHCP, NBNS) y el usuario (Kerberos, User-Agent) a partir de un pcap.
- Exportar objetos permite analizar el malware y las páginas de phishing.
- Reconocer IoC (URLs, dominios, hashes) es fundamental para poder correlacionar con otras fuentes como VirusTotal.

En resumen, el flujo sería: configurar la vista, filtrar el ruido, identificar hosts y usuarios, seguir las comunicaciones sospechosas, exportar objetos y sacar los IoC.

## 9. Pendientes

Faltan los tutoriales 5 (descifrar HTTPS) y 6 (Trickbot) porque no había capturas ni pantallazos en la carpeta. Para completarlos habría que bajar los pcaps de Unit 42, hacer los pasos y agregar los pantallazos.

## 10. Actualizar el repositorio

Como la carpeta ya es un repositorio Git y el historial quedó reescrito (se eliminaron los archivos maliciosos del commit anterior), para subir la versión limpia hay que forzar el push:

```
cd C:\Users\Alumno\Downloads\ValentinLagoValdez-Wireshark
git push --force origin master
```

Es seguro hacerlo con `--force` porque el repositorio es nuevo y solo lo tenés vos. Si GitHub pide credenciales, poné tu usuario y un **Personal Access Token** como contraseña.

El link del entregable queda:

```
https://github.com/lentinva024/ValentinL-Wireshark
```


