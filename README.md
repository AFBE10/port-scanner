# Escáner de Puertos TCP

![Python](https://img.shields.io/badge/Python-3.9%2B-3776AB?logo=python&logoColor=white)
![License](https://img.shields.io/badge/License-MIT-green)
![Dependencies](https://img.shields.io/badge/dependencies-0-brightgreen)

Escáner de puertos TCP concurrente escrito en Python con la librería
estándar. Permite detectar puertos abiertos, identificar el servicio
asociado, capturar banners de forma pasiva y exportar los resultados a
JSON o CSV.

> **Uso exclusivo en redes propias o con autorización expresa.** Consulta
> [ETHICS.md](ETHICS.md) antes de utilizar la herramienta.

## ¿Por qué hice este proyecto?
Este proyecto nació como parte de mi formación en ciberseguridad defensiva y redes. Quería entender de primera mano cómo opera el protocolo TCP a bajo nivel y cómo las aplicaciones interactúan con el sistema operativo mediante **sockets**. 
Además, construir este escáner desde cero me permitió superar el reto de la lentitud inicial implementando concurrencia (`ThreadPoolExecutor`), logrando pasar de un escaneo secuencial tardado a un análisis de puertos eficiente y rápido.

## ¿Cómo funciona?
El script está estructurado de forma modular en `src/scanner.py` y opera bajo las siguientes fases:
1. **Resolución DNS y Argumentos:** Utiliza `argparse` para capturar la IP/dominio y el rango de puertos, resolviendo el objetivo a través de `getaddrinfo`.
2. **Escaneo TCP No Bloqueante:** Emplea sockets en modo no bloqueante combinados con `select()` y `SO_ERROR` para verificar el estado de los puertos (abierto, cerrado o filtrado) de manera robusta tanto en Linux como en Windows.
3. **Concurrencia con Hilos:** Divide el rango de puertos en un pool de hilos (`ThreadPoolExecutor`) configurable con el parámetro `-T`, lo que reduce drásticamente el tiempo total de ejecución.
4. **Banner Grabbing:** Si un puerto está abierto, intenta establecer una breve lectura de banner con un timeout controlado para identificar el servicio que corre detrás.
5. **Exportación de Datos:** Permite volcar los resultados estructurados a un archivo `.json` o `.csv` para auditorías o respaldos.

## Demo / Capturas
*(Espacio reservado para el GIF de demostración del escaneo en paralelo)*

> **Demostración en ejecución:**
> ```bash
> python src/scanner.py -t 127.0.0.1 -p 1-1024 -T 100 --output reporte.json
> ```
> ![Demo del Escáner](./docs/demo.gif)

## Características

- Escaneo TCP `connect` concurrente mediante un pool de hilos.
- Número de hilos configurable (`-T`, por defecto 100).
- Detección de estados `abierto`, `cerrado` y `filtrado`.
- Salida ordenada por número de puerto, independientemente del orden de
  finalización de los hilos.
- Banner grabbing pasivo opcional con timeout independiente de 0,5 s.
- Exportación de resultados a JSON o CSV.
- Progreso en tiempo real en `stderr` (cuando la terminal lo permite).
- Interrupción limpia con `Ctrl+C`, mostrando y exportando los resultados
  parciales.
- Sin dependencias externas.

## Tecnologías utilizadas

| Tecnología | Uso en el proyecto |
|------------|--------------------|
| **Python 3.9+** | Lenguaje y runtime. |
| **`socket`** | Conexiones TCP, `connect_ex`, `recv` y resolución DNS. |
| **`select`** | Espera de conexiones no bloqueantes con timeout. |
| **`concurrent.futures`** | `ThreadPoolExecutor` y `wait` para el escaneo paralelo. |
| **`argparse`** | Interfaz de línea de comandos y validación de argumentos. |
| **`json` / `csv`** | Exportación de reportes. |
| **`dataclasses` / `enum`** | Modelo de datos de objetivos y resultados. |
| **`time` / `datetime`** | Medición de tiempos y metadatos del reporte. |

Se eligió `ThreadPoolExecutor` porque el escaneo es una carga **I/O-bound**:
las operaciones de socket liberan el GIL, por lo que los hilos aportan
paralelismo real con una complejidad mucho menor que `asyncio`.

## Instalación

### Requisitos

- Python **3.9 o superior**.
- No se requieren paquetes externos.

### Pasos

```bash
git clone <URL-del-repositorio>
cd port-scanner
```

Opcionalmente, crea y activa un entorno virtual:

```bash
python -m venv .venv
```

**Windows (PowerShell):**
```powershell
.venv\Scripts\Activate.ps1
```

**Windows (CMD):**
```cmd
.venv\Scripts\activate.bat
```

**Linux / macOS:**
```bash
source .venv/bin/activate
```

Verifica la instalación:

```bash
python src/scanner.py --help
```

## Uso rápido

```bash
# Escaneo básico de un rango
python src/scanner.py -t 127.0.0.1 -p 1-1024

# Escaneo con 200 hilos
python src/scanner.py -t 127.0.0.1 -p 1-1024 -T 200

# Puertos concretos + banners
python src/scanner.py -t 192.168.1.10 -p 22,80,443 -b

# Exportar a JSON
python src/scanner.py -t 192.168.1.10 -p 1-1024 -T 200 -b -o reporte.json

# Exportar a CSV
python src/scanner.py -t 192.168.1.10 -p 1-1024 -o reporte.csv
```

## Argumentos

| Argumento | Descripción |
|-----------|-------------|
| `-t`, `--target` | Dirección IP o dominio objetivo (**obligatorio**). |
| `-p`, `--ports` | Puertos a escanear: `80`, `1-1024` o `22,80,443` (**obligatorio**). |
| `--timeout SEG` | Timeout de conexión por puerto en segundos (por defecto `1.0`). |
| `-T`, `--threads N` | Número de hilos concurrentes, `1-1024` (por defecto `100`). |
| `-b`, `--banner` | Captura el banner de los servicios en puertos abiertos (desactivado por defecto). |
| `-o`, `--output ARCHIVO` | Exporta los resultados a un archivo JSON o CSV. |
| `--format {json,csv}` | Fuerza el formato de exportación. Requiere `-o`. Si se omite, se infiere de la extensión (por defecto JSON). |

## Ejemplo de salida

```text
==============================================================
  ESCÁNER DE PUERTOS TCP
==============================================================
  Objetivo : 192.168.1.10 (192.168.1.10)
  Puertos  : 22, 80, 443 (3 puertos)
  Hilos    : 100
  Timeout  : 1 s por puerto
  Banner   : activado (0.5 s)
--------------------------------------------------------------
  [abierto]    22/tcp   ssh           banner: SSH-2.0-OpenSSH_9.6p1 Ubuntu
  [abierto]    80/tcp   http
  [cerrado]   443/tcp   https
--------------------------------------------------------------
  Escaneados: 3/3
  Abiertos  : 2
  Cerrados  : 1
  Filtrados : 0
  Puertos abiertos: 22, 80
  Tiempo total: 0.51 s
  Exportado : reporte.json (JSON)
==============================================================
```

## Exportación de resultados

La exportación se activa con `-o`/`--output`. El formato se determina así:

1. Si se indica `--format json` o `--format csv`, se usa ese formato.
2. Si no, se infiere de la extensión: `.csv` → CSV; cualquier otra
   extensión (o ninguna) → JSON.

### JSON

Incluye metadatos del escaneo, resumen y un objeto por puerto:

```json
{
  "target": { "host": "192.168.1.10", "address": "192.168.1.10" },
  "scan": {
    "started_at": "2026-11-04T18:31:40+00:00",
    "finished_at": "2026-11-04T18:31:40+00:00",
    "duration_seconds": 0.511,
    "ports_requested": 3,
    "ports_scanned": 3,
    "threads": 100,
    "connect_timeout_seconds": 1.0,
    "banner_grabbing": true,
    "interrupted": false
  },
  "summary": {
    "open": 2,
    "closed": 1,
    "filtered": 0,
    "open_ports": [22, 80]
  },
  "results": [
    {
      "port": 22,
      "state": "abierto",
      "service": "ssh",
      "banner": "SSH-2.0-OpenSSH_9.6p1 Ubuntu",
      "detail": ""
    }
  ]
}
```

### CSV

Se genera con codificación UTF-8 con BOM para facilitar su apertura en
Excel y contiene las columnas:

```csv
port,state,service,banner,detail
22,abierto,ssh,SSH-2.0-OpenSSH_9.6p1 Ubuntu,
80,abierto,http,,
443,cerrado,https,,
```

Si el escaneo se interrumpe con `Ctrl+C`, se exportan los resultados
obtenidos hasta ese momento y el JSON lo refleja con
`"interrupted": true`.

Las celdas de texto que comienzan por `=`, `+`, `-` o `@` se prefijan con
una comilla simple en el CSV para evitar la inyección de fórmulas al abrir
el archivo en una hoja de cálculo.

## Rendimiento: secuencial vs. paralelo

El escaneo es I/O-bound, por lo que el tiempo depende principalmente de
los timeouts de red. Con un único hilo, los timeouts se suman; con varios,
se solapan.

### Benchmark orientativo

Condiciones de la medición:

- 20 puertos filtrados (`80-99`) contra `192.0.2.1` (TEST-NET-1, sin host).
- Timeout de conexión: `0.5 s`.
- Windows, Python 3.12.10.
- `-T 1` equivale al modo secuencial; `-T 20` usa un hilo por puerto.

| Modo | Hilos | Puertos | Timeout | Tiempo medido | Aceleración |
|------|------:|--------:|--------:|--------------:|------------:|
| Secuencial | 1 | 20 | 0.5 s | **10.20 s** | 1× |
| Paralelo | 20 | 20 | 0.5 s | **0.51 s** | ≈ **20×** |

El resultado teórico es coherente con la fórmula:

```text
Secuencial ≈ puertos × timeout
Paralelo   ≈ (puertos / hilos) × timeout + sobrecarga
```

En redes reales la aceleración puede variar por la latencia, el ancho de
banda, las limitaciones del objetivo, los firewalls y el sistema operativo.
Un número excesivo de hilos no mejora indefinidamente y puede saturar la
red o los recursos locales; para la mayoría de auditorías, **100 hilos**
es un valor equilibrado.

## Banner grabbing

Con `-b`/`--banner`, tras confirmar que un puerto está abierto se intenta
leer el banner que el servicio envía por iniciativa propia, **sin enviar
datos ni comandos**. La lectura tiene un timeout propio de `0.5 s`, por lo
que:

- Los servicios que no envían texto espontáneamente (HTTPS puro,
  protocolos que esperan al cliente) no bloquean el escaneo.
- El puerto sigue apareciendo como `abierto` aunque no se obtenga banner.
- El texto se sanea (sin secuencias ANSI ni caracteres de control), se
  unifica en una línea y se trunca a 100 caracteres.

## Estructura del proyecto

```text
port-scanner/
├── src/
│   └── scanner.py    # Script principal
├── README.md         # Documentación
├── ETHICS.md         # Uso responsable y legal
└── LICENSE           # Licencia MIT
```

## Códigos de salida

| Código | Significado |
|--------|-------------|
| `0` | Escaneo y exportación completados correctamente. |
| `1` | Error controlado (DNS, escritura del reporte, etc.). |
| `2` | Error de argumentos de `argparse`. |
| `130` | Escaneo interrumpido con `Ctrl+C`. |

## Limitaciones

- Realiza un escaneo TCP `connect` completo; no es un escaneo SYN
  semiabierto.
- No implementa detección de sistema operativo ni versiones más allá del
  banner.
- La captura de banner es pasiva: algunos servicios no ofrecen información
  sin un protocolo específico.
- Los firewalls pueden hacer que un puerto abierto aparezca como
  `filtrado`.
- Si el objetivo resuelve a IPv4 e IPv6, se prioriza IPv4.
- El escaneo paralelo puede consumir recursos del objetivo; usa un número
  de hilos adecuado y respeta el alcance autorizado.

## Ética, legalidad y licencia

Esta herramienta debe utilizarse **únicamente** en redes propias o con
autorización escrita del propietario. Uso no autorizado puede ser ilegal.
Lee el documento completo en [ETHICS.md](ETHICS.md).

El código se distribuye bajo la licencia **MIT**. Consulta
[LICENSE](LICENSE) para más detalles.
