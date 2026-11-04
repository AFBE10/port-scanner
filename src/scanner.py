#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Escáner de puertos TCP concurrente.

Herramienta básica de reconocimiento pensada para auditorías autorizadas
y laboratorios. Escanea los puertos indicados en paralelo mediante un
pool de hilos, ordena los resultados por número de puerto, muestra el
tiempo total y, opcionalmente, captura banners y exporta el reporte a
JSON o CSV.

Uso:
    python scanner.py -t 127.0.0.1 -p 1-1024
    python scanner.py -t example.com -p 22,80,443 --timeout 0.5 -T 200
    python scanner.py -t 192.168.1.10 -p 1-1024 -b -o reporte.json

AVISO: utiliza este script solo contra sistemas sobre los que tengas
permiso explícito. El escaneo de puertos sin autorización puede ser
ilegal en tu jurisdicción.
"""

from __future__ import annotations

import argparse
import csv
import errno
import json
import os
import re
import select
import socket
import sys
import time
from collections import Counter
from concurrent.futures import FIRST_COMPLETED, ThreadPoolExecutor, wait
from dataclasses import dataclass
from datetime import datetime, timezone
from enum import Enum
from typing import Callable, List, Optional, Sequence, Tuple


# ---------------------------------------------------------------------------
# Constantes
# ---------------------------------------------------------------------------

DEFAULT_TIMEOUT: float = 1.0
DEFAULT_BANNER_TIMEOUT: float = 0.5
DEFAULT_THREADS: int = 100
MAX_THREADS: int = 1024
MIN_PORT: int = 1
MAX_PORT: int = 65535

# Tamaño máximo de la primera lectura y longitud mostrada del banner.
BANNER_BUFFER_SIZE: int = 1024
MAX_BANNER_LENGTH: int = 100

# Secuencias ANSI (colores, control) que se eliminan de los banners.
_ANSI_ESCAPE_RE = re.compile(r"\x1b\[[0-?]*[ -/]*[@-~]")

# Intervalo máximo de espera entre comprobaciones de finalización. Mantenerlo
# corto permite que Ctrl+C se procese sin esperar al timeout de cada socket.
WAIT_SLICE: float = 0.2

# Firma del callback opcional que informa del progreso del escaneo.
ProgressCallback = Callable[[int, int], None]

# Códigos devueltos por connect_ex() que consideramos "cerrado".
CLOSED_ERRNOS = frozenset({errno.ECONNREFUSED, errno.ECONNRESET})

# Códigos que consideramos "filtrado" (sin respuesta o red inalcanzable).
FILTERED_ERRNOS = frozenset(
    {errno.ETIMEDOUT, errno.EHOSTUNREACH, errno.ENETUNREACH}
)

# Códigos de "conexión en curso" que devuelve connect_ex() en modo no
# bloqueante (habitual en Windows cuando se configura un timeout).
IN_PROGRESS_ERRNOS = frozenset(
    {errno.EWOULDBLOCK, errno.EINPROGRESS, errno.EALREADY}
)


# ---------------------------------------------------------------------------
# Modelo de datos
# ---------------------------------------------------------------------------


class ScannerError(Exception):
    """Error controlado del escáner (se muestra sin traceback)."""


class PortState(str, Enum):
    """Estado posible de un puerto TCP."""

    OPEN = "abierto"
    CLOSED = "cerrado"
    FILTERED = "filtrado"


@dataclass(frozen=True)
class Target:
    """Objetivo ya resuelto a una dirección concreta."""

    host: str                 # Nombre o IP tal como lo escribió el usuario.
    address: str              # Dirección IP resuelta.
    family: int               # AF_INET o AF_INET6.
    sockaddr: Tuple           # sockaddr base devuelto por getaddrinfo().


@dataclass(frozen=True)
class PortResult:
    """Resultado del escaneo de un puerto."""

    port: int
    state: PortState
    detail: str = ""
    banner: str = ""


# ---------------------------------------------------------------------------
# Parseo de argumentos
# ---------------------------------------------------------------------------


def _validate_port(port: int) -> int:
    """Comprueba que un puerto esté en el rango válido y lo devuelve."""
    if not MIN_PORT <= port <= MAX_PORT:
        raise argparse.ArgumentTypeError(
            f"puerto fuera de rango: {port} (válido: {MIN_PORT}-{MAX_PORT})"
        )
    return port


def parse_ports(spec: str) -> List[int]:
    """Convierte una especificación de puertos en una lista ordenada.

    Formatos aceptados:
        "80"            -> [80]
        "1-1024"        -> [1, 2, ..., 1024]
        "22,80,443"     -> [22, 80, 443]
        "1-100,443"     -> [1, ..., 100, 443]

    Los duplicados se eliminan conservando el orden de aparición.
    """
    ports: List[int] = []

    for chunk in spec.split(","):
        chunk = chunk.strip()
        if not chunk:
            raise argparse.ArgumentTypeError(
                f"especificación de puertos vacía en '{spec}'"
            )

        if "-" in chunk:
            start_text, _, end_text = chunk.partition("-")
            start_text, end_text = start_text.strip(), end_text.strip()

            if not (start_text.isdigit() and end_text.isdigit()):
                raise argparse.ArgumentTypeError(
                    f"rango de puertos inválido: '{chunk}'"
                )

            start, end = _validate_port(int(start_text)), _validate_port(
                int(end_text)
            )
            if start > end:
                raise argparse.ArgumentTypeError(
                    f"rango invertido: '{chunk}' (inicio mayor que fin)"
                )
            ports.extend(range(start, end + 1))
        else:
            if not chunk.isdigit():
                raise argparse.ArgumentTypeError(
                    f"puerto inválido: '{chunk}'"
                )
            ports.append(_validate_port(int(chunk)))

    # Elimina duplicados manteniendo el orden original.
    return list(dict.fromkeys(ports))


def positive_float(text: str) -> float:
    """Valida un timeout positivo para argparse."""
    try:
        value = float(text)
    except ValueError:
        raise argparse.ArgumentTypeError(
            f"timeout inválido: '{text}' (debe ser un número)"
        ) from None

    if value <= 0:
        raise argparse.ArgumentTypeError("el timeout debe ser mayor que 0")
    return value


def thread_count(text: str) -> int:
    """Valida el número de hilos concurrentes para argparse."""
    try:
        value = int(text)
    except ValueError:
        raise argparse.ArgumentTypeError(
            f"número de hilos inválido: '{text}'"
        ) from None

    if not 1 <= value <= MAX_THREADS:
        raise argparse.ArgumentTypeError(
            f"número de hilos fuera de rango: {value} "
            f"(válido: 1-{MAX_THREADS})"
        )
    return value


def build_parser() -> argparse.ArgumentParser:
    """Construye el parser de argumentos de la línea de comandos."""
    parser = argparse.ArgumentParser(
        prog="scanner.py",
        description="Escáner de puertos TCP concurrente (uso defensivo).",
        epilog=(
            "Ejemplos:\n"
            "  python scanner.py -t 127.0.0.1 -p 1-1024\n"
            "  python scanner.py -t example.com -p 443\n"
            "  python scanner.py -t example.com -p 1-1024 -b\n"
            "  python scanner.py -t 192.168.1.10 -p 22,80,443 -T 200\n"
            "  python scanner.py -t 10.0.0.5 -p 1-65535 -T 500 --timeout 0.5\n"
            "  python scanner.py -t 127.0.0.1 -p 1-1024 -b -o reporte.json"
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument(
        "-t",
        "--target",
        required=True,
        help="dirección IP o dominio objetivo",
    )
    parser.add_argument(
        "-p",
        "--ports",
        required=True,
        type=parse_ports,
        metavar="RANGO",
        help="puertos a escanear: '80', '1-1024' o '22,80,443'",
    )
    parser.add_argument(
        "--timeout",
        type=positive_float,
        default=DEFAULT_TIMEOUT,
        metavar="SEG",
        help=f"timeout por conexión en segundos (por defecto: {DEFAULT_TIMEOUT})",
    )
    parser.add_argument(
        "-T",
        "--threads",
        type=thread_count,
        default=DEFAULT_THREADS,
        metavar="N",
        help=(
            f"número de hilos concurrentes, 1-{MAX_THREADS} "
            f"(por defecto: {DEFAULT_THREADS})"
        ),
    )
    parser.add_argument(
        "-b",
        "--banner",
        action="store_true",
        help=(
            "intenta leer el banner del servicio en los puertos abiertos "
            f"(timeout de {DEFAULT_BANNER_TIMEOUT} s)"
        ),
    )
    parser.add_argument(
        "-o",
        "--output",
        metavar="ARCHIVO",
        help="exporta los resultados a un archivo JSON o CSV",
    )
    parser.add_argument(
        "--format",
        dest="output_format",
        choices=("json", "csv"),
        help=(
            "formato de exportación; si se omite se infiere de la "
            "extensión del archivo (por defecto: json)"
        ),
    )
    return parser


# ---------------------------------------------------------------------------
# Resolución y escaneo
# ---------------------------------------------------------------------------


def resolve_target(host: str) -> Target:
    """Resuelve un dominio o IP a una dirección concreta (IPv4 o IPv6).

    Lanza ScannerError si el nombre no puede resolverse.
    """
    try:
        infos = socket.getaddrinfo(host, 0, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        raise ScannerError(
            f"no se pudo resolver el objetivo '{host}': {exc.strerror or exc}"
        ) from exc

    if not infos:
        raise ScannerError(f"no se encontró ninguna dirección para '{host}'")

    # Se prefiere IPv4 cuando el host ofrece ambas familias; así "localhost"
    # apunta a 127.0.0.1 en lugar de ::1. Si solo hay IPv6, se usa igualmente.
    infos.sort(key=lambda info: info[0] != socket.AF_INET)

    family, _, _, _, sockaddr = infos[0]
    return Target(host=host, address=str(sockaddr[0]), family=family, sockaddr=sockaddr)


def _sockaddr_with_port(sockaddr: Tuple, port: int) -> Tuple:
    """Sustituye el puerto dentro de un sockaddr de IPv4 o IPv6."""
    return (sockaddr[0], port) + tuple(sockaddr[2:])


def _wait_for_connection(sock: socket.socket, timeout: float) -> int:
    """Espera a que termine un connect no bloqueante y devuelve SO_ERROR.

    En Windows, connect_ex() puede devolver WSAEWOULDBLOCK de inmediato;
    select() espera a que el socket sea escribible y SO_ERROR indica el
    resultado real de la conexión (0 si se estableció).
    """
    _, writable, exceptional = select.select([], [sock], [sock], timeout)

    if not writable and not exceptional:
        raise socket.timeout("tiempo de conexión agotado")

    return sock.getsockopt(socket.SOL_SOCKET, socket.SO_ERROR)


def _sanitize_banner(raw: bytes) -> str:
    """Convierte los bytes del banner en una línea de texto segura.

    Se eliminan caracteres de control (incluidas posibles secuencias ANSI)
    para no alterar la terminal, se juntan las líneas y se limita la
    longitud mostrada.
    """
    text = raw.decode("utf-8", errors="replace").replace("\ufffd", "?")
    text = _ANSI_ESCAPE_RE.sub("", text)
    lines: List[str] = []

    for line in text.splitlines():
        cleaned = "".join(
            char if char.isprintable() else " " for char in line
        )
        cleaned = " ".join(cleaned.split())
        if cleaned:
            lines.append(cleaned)

    banner = " | ".join(lines)
    if len(banner) > MAX_BANNER_LENGTH:
        banner = banner[: MAX_BANNER_LENGTH - 3].rstrip() + "..."
    return banner


def _grab_banner(sock: socket.socket, timeout: float) -> str:
    """Lee el banner inicial de un socket ya conectado.

    Aplica un timeout corto y exclusivo para la recepción: si el servicio
    no envía datos por iniciativa propia (por ejemplo, HTTPS o protocolos
    personalizados), se devuelve una cadena vacía sin afectar al estado
    del puerto ni bloquear el escaneo.
    """
    sock.settimeout(timeout)
    try:
        data = sock.recv(BANNER_BUFFER_SIZE)
    except socket.timeout:
        return ""
    except OSError:
        return ""

    if not data:
        return ""
    return _sanitize_banner(data)


def scan_port(
    target: Target,
    port: int,
    timeout: float = DEFAULT_TIMEOUT,
    grab_banner: bool = False,
    banner_timeout: float = DEFAULT_BANNER_TIMEOUT,
) -> PortResult:
    """Escanea un único puerto TCP y devuelve su estado.

    El socket se deja en modo no bloqueante y connect_ex() inicia la
    conexión; select() espera como máximo ``timeout`` segundos. Se usa
    connect_ex() para evitar excepciones por conexiones rechazadas.
    Un timeout se trata como puerto filtrado.

    Si ``grab_banner`` es verdadero y el puerto está abierto, se intenta
    leer el banner del servicio antes de cerrar el socket, esperando como
    máximo ``banner_timeout`` segundos.
    """
    address = _sockaddr_with_port(target.sockaddr, port)

    with socket.socket(target.family, socket.SOCK_STREAM) as sock:
        sock.setblocking(False)
        try:
            code = sock.connect_ex(address)
            if code in IN_PROGRESS_ERRNOS:
                code = _wait_for_connection(sock, timeout)
        except socket.timeout:
            return PortResult(port, PortState.FILTERED, "sin respuesta (timeout)")
        except OSError as exc:
            return PortResult(
                port, PortState.FILTERED, exc.strerror or str(exc)
            )

        banner = ""
        if code == 0 and grab_banner:
            banner = _grab_banner(sock, banner_timeout)

    if code == 0:
        return PortResult(port, PortState.OPEN, banner=banner)
    if code in CLOSED_ERRNOS:
        return PortResult(port, PortState.CLOSED)
    if code in FILTERED_ERRNOS:
        return PortResult(port, PortState.FILTERED, "red inalcanzable")

    # Cualquier otro código se muestra como cerrado con el detalle del error.
    return PortResult(port, PortState.CLOSED, f"código {code}")


def scan_ports(
    target: Target,
    ports: Sequence[int],
    timeout: float = DEFAULT_TIMEOUT,
    max_workers: int = DEFAULT_THREADS,
    grab_banner: bool = False,
    banner_timeout: float = DEFAULT_BANNER_TIMEOUT,
    progress: Optional[ProgressCallback] = None,
) -> Tuple[List[PortResult], bool]:
    """Escanea todos los puertos en paralelo y ordena el resultado final.

    Devuelve una tupla ``(resultados, interrumpido)``. Los resultados se
    ordenan por número de puerto para que la salida sea determinista
    aunque los hilos terminen en cualquier orden.

    Si ``grab_banner`` es verdadero, cada hilo intenta leer el banner de
    los puertos abiertos con ``banner_timeout``.

    Si se recibe ``progress``, se invoca con ``(completados, total)``
    después de cada puerto terminado. Al pulsar Ctrl+C se cancelan las
    tareas pendientes y se devuelven los resultados ya obtenidos.
    """
    results: List[PortResult] = []
    interrupted = False
    total = len(ports)

    executor = ThreadPoolExecutor(max_workers=max_workers)
    pending = {
        executor.submit(
            scan_port,
            target,
            port,
            timeout,
            grab_banner,
            banner_timeout,
        )
        for port in ports
    }
    completed = 0

    try:
        # Se espera por tandas cortas en lugar de bloquear hasta agotar todas
        # las tareas: así Ctrl+C se atiende aunque queden sockets pendientes.
        while pending:
            done, pending = wait(
                pending,
                timeout=WAIT_SLICE,
                return_when=FIRST_COMPLETED,
            )
            for future in done:
                results.append(future.result())
                completed += 1
                if progress is not None:
                    progress(completed, total)
    except KeyboardInterrupt:
        interrupted = True
        for future in pending:
            future.cancel()
    finally:
        # No bloquea la salida: los hilos en curso terminan, como máximo,
        # al agotarse su propio timeout.
        executor.shutdown(wait=False, cancel_futures=True)

    results.sort(key=lambda result: result.port)
    return results, interrupted


def service_name(port: int) -> str:
    """Devuelve el nombre de servicio asociado a un puerto (si se conoce)."""
    try:
        return socket.getservbyport(port, "tcp")
    except OSError:
        return "-"


# ---------------------------------------------------------------------------
# Exportación de resultados
# ---------------------------------------------------------------------------


def resolve_output_format(path: str, explicit: Optional[str]) -> str:
    """Determina el formato de salida a partir de --format o la extensión."""
    if explicit:
        return explicit
    extension = os.path.splitext(path)[1].lower()
    return "csv" if extension == ".csv" else "json"


def _csv_safe(value: object) -> str:
    """Evita la inyección de fórmulas al abrir el CSV en una hoja de cálculo."""
    text = str(value)
    if text.startswith(("=", "+", "-", "@", "\t", "\r")):
        return "'" + text
    return text


def export_results(
    path: str,
    output_format: str,
    target: Target,
    results: Sequence[PortResult],
    *,
    requested: int,
    elapsed: float,
    started_at: datetime,
    finished_at: datetime,
    threads: int,
    timeout: float,
    banner_enabled: bool,
    interrupted: bool,
) -> None:
    """Exporta los resultados del escaneo a JSON o CSV.

    El JSON incluye metadatos del escaneo (objetivo, tiempos, hilos,
    timeouts y resumen). El CSV contiene una fila por puerto. Lanza
    ScannerError si el archivo no se puede escribir.
    """
    counts = Counter(result.state for result in results)

    payload = {
        "target": {
            "host": target.host,
            "address": target.address,
        },
        "scan": {
            "started_at": started_at.isoformat(timespec="seconds"),
            "finished_at": finished_at.isoformat(timespec="seconds"),
            "duration_seconds": round(elapsed, 3),
            "ports_requested": requested,
            "ports_scanned": len(results),
            "threads": threads,
            "connect_timeout_seconds": timeout,
            "banner_grabbing": banner_enabled,
            "interrupted": interrupted,
        },
        "summary": {
            "open": counts[PortState.OPEN],
            "closed": counts[PortState.CLOSED],
            "filtered": counts[PortState.FILTERED],
            "open_ports": [
                result.port
                for result in results
                if result.state is PortState.OPEN
            ],
        },
        "results": [
            {
                "port": result.port,
                "state": result.state.value,
                "service": service_name(result.port),
                "banner": result.banner,
                "detail": result.detail,
            }
            for result in results
        ],
    }

    try:
        if output_format == "csv":
            # utf-8-sig facilita la apertura del CSV en Excel.
            with open(path, "w", encoding="utf-8-sig", newline="") as file:
                writer = csv.DictWriter(
                    file,
                    fieldnames=(
                        "port",
                        "state",
                        "service",
                        "banner",
                        "detail",
                    ),
                )
                writer.writeheader()
                for result in results:
                    writer.writerow(
                        {
                            "port": result.port,
                            "state": result.state.value,
                            "service": _csv_safe(service_name(result.port)),
                            "banner": _csv_safe(result.banner),
                            "detail": _csv_safe(result.detail),
                        }
                    )
        else:
            with open(path, "w", encoding="utf-8") as file:
                json.dump(payload, file, ensure_ascii=False, indent=2)
                file.write("\n")
    except OSError as exc:
        raise ScannerError(
            f"no se pudo escribir '{path}': {exc.strerror or exc}"
        ) from exc


# ---------------------------------------------------------------------------
# Presentación por consola
# ---------------------------------------------------------------------------


class Colors:
    """Códigos ANSI para la salida por consola."""

    RESET = "\033[0m"
    BOLD = "\033[1m"
    GREEN = "\033[32m"
    RED = "\033[31m"
    YELLOW = "\033[33m"
    CYAN = "\033[36m"


_STATE_COLORS = {
    PortState.OPEN: Colors.GREEN,
    PortState.CLOSED: Colors.RED,
    PortState.FILTERED: Colors.YELLOW,
}


def _configure_output() -> None:
    """Fuerza UTF-8 cuando la salida está redirigida (acentos y símbolos)."""
    for stream in (sys.stdout, sys.stderr):
        if stream.isatty():
            continue
        try:
            stream.reconfigure(encoding="utf-8", errors="replace")
        except (AttributeError, OSError):
            pass


def _enable_windows_ansi() -> None:
    """Activa las secuencias ANSI en consolas Windows compatibles."""
    if os.name != "nt":
        return
    try:
        import ctypes

        kernel32 = ctypes.windll.kernel32
        handle = kernel32.GetStdHandle(-11)  # STD_OUTPUT_HANDLE
        mode = ctypes.c_uint32()
        if kernel32.GetConsoleMode(handle, ctypes.byref(mode)):
            # ENABLE_VIRTUAL_TERMINAL_PROCESSING
            kernel32.SetConsoleMode(handle, mode.value | 0x0004)
    except (AttributeError, OSError):
        pass


def _supports_color() -> bool:
    """Indica si la salida admite color (TTY y NO_COLOR no definido)."""
    if sys.stdout.isatty() and "NO_COLOR" not in os.environ:
        _enable_windows_ansi()
        return True
    return False


def _paint(text: str, color: str, enabled: bool) -> str:
    """Aplica un color ANSI al texto si el color está habilitado."""
    if not enabled:
        return text
    return f"{color}{text}{Colors.RESET}"


def make_progress_reporter(total: int) -> ProgressCallback:
    """Crea un callback que muestra el progreso en stderr.

    Solo escribe si stderr es una terminal, para no contaminar la salida
    redirigida, y limita las actualizaciones a ~10 por segundo.
    """
    if not sys.stderr.isatty() or total == 0:
        return lambda _done, _total: None

    last_update = 0.0

    def report(done: int, _total: int) -> None:
        nonlocal last_update
        now = time.monotonic()
        if done < total and now - last_update < 0.1:
            return
        last_update = now
        percent = done * 100 / total
        sys.stderr.write(f"\r  Progreso: {done}/{total} ({percent:5.1f}%)")
        if done == total:
            sys.stderr.write("\n")
        sys.stderr.flush()

    return report


def describe_ports(ports: Sequence[int]) -> str:
    """Describe de forma compacta la selección de puertos."""
    total = len(ports)
    if total == 1:
        return str(ports[0])

    suffix = f" ({total} puertos)"
    if list(ports) == list(range(ports[0], ports[-1] + 1)):
        return f"{ports[0]}-{ports[-1]}{suffix}"
    if total <= 10:
        return ", ".join(str(port) for port in ports) + suffix

    return f"{total} puertos"


def print_header(
    target: Target,
    ports: Sequence[int],
    timeout: float,
    threads: int,
    banner_enabled: bool,
    color: bool,
) -> None:
    """Muestra la cabecera del escaneo."""
    print("=" * 62)
    print(_paint("  ESCÁNER DE PUERTOS TCP", Colors.BOLD + Colors.CYAN, color))
    print("=" * 62)
    print(f"  Objetivo : {target.host} ({target.address})")
    print(f"  Puertos  : {describe_ports(ports)}")
    print(f"  Hilos    : {threads}")
    print(f"  Timeout  : {timeout:g} s por puerto")
    if banner_enabled:
        print(f"  Banner   : activado ({DEFAULT_BANNER_TIMEOUT:g} s)")
    else:
        print("  Banner   : desactivado")
    print("-" * 62)


def format_result(result: PortResult, color: bool) -> str:
    """Formatea una línea de resultado alineada."""
    label = f"[{result.state.value}]"
    label_colored = _paint(label, _STATE_COLORS[result.state], color)
    padding = " " * (12 - len(label))

    extras: List[str] = []
    if result.banner:
        extras.append(f"banner: {result.banner}")
    if result.detail:
        extras.append(f"({result.detail})")
    suffix = ("  " + "  ".join(extras)) if extras else ""

    return (
        f"  {label_colored}{padding}"
        f"{result.port:>5}/tcp   {service_name(result.port):<12}{suffix}"
    )


def print_summary(
    results: Sequence[PortResult],
    requested: int,
    elapsed: float,
    color: bool,
    interrupted: bool,
    export_note: Optional[str] = None,
) -> None:
    """Muestra el resumen final del escaneo."""
    counts = Counter(result.state for result in results)
    open_ports = [result.port for result in results if result.state is PortState.OPEN]

    print("-" * 62)
    if interrupted:
        print(_paint("  [!] Escaneo interrumpido antes de finalizar.", Colors.YELLOW, color))
        print(f"  Escaneados: {len(results)}/{requested}")
    else:
        print(f"  Escaneados: {len(results)}/{requested}")

    print(
        "  Abiertos  : "
        + _paint(str(counts[PortState.OPEN]), Colors.GREEN, color)
    )
    print(
        "  Cerrados  : "
        + _paint(str(counts[PortState.CLOSED]), Colors.RED, color)
    )
    print(
        "  Filtrados : "
        + _paint(str(counts[PortState.FILTERED]), Colors.YELLOW, color)
    )

    if open_ports:
        print("  Puertos abiertos: " + ", ".join(str(p) for p in open_ports))

    print(f"  Tiempo total: {elapsed:.2f} s")
    if export_note:
        print(f"  Exportado : {export_note}")
    print("=" * 62)


# ---------------------------------------------------------------------------
# Punto de entrada
# ---------------------------------------------------------------------------


def main(argv: Optional[Sequence[str]] = None) -> int:
    """Ejecuta el escáner y devuelve un código de salida.

    Códigos:
        0   -> escaneo completado
        1   -> error controlado (DNS, etc.)
        130 -> interrumpido por el usuario (Ctrl+C)
    """
    _configure_output()
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.output_format and not args.output:
        parser.error("--format requiere --output/-o")

    color = _supports_color()

    try:
        target = resolve_target(args.target)
    except ScannerError as exc:
        print(f"[error] {exc}", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        print("\n[!] Cancelado por el usuario.", file=sys.stderr)
        return 130

    ports: List[int] = args.ports
    print_header(
        target,
        ports,
        args.timeout,
        args.threads,
        args.banner,
        color,
    )

    started_at = datetime.now(timezone.utc)
    started = time.perf_counter()
    results, interrupted = scan_ports(
        target,
        ports,
        timeout=args.timeout,
        max_workers=args.threads,
        grab_banner=args.banner,
        progress=make_progress_reporter(len(ports)),
    )
    elapsed = time.perf_counter() - started
    finished_at = datetime.now(timezone.utc)

    if interrupted:
        print(file=sys.stderr)  # Cierra la línea de progreso si existe.
        print(
            "[!] Escaneo interrumpido por el usuario (Ctrl+C).",
            file=sys.stderr,
        )

    # Se imprimen al final y ordenados por puerto: la concurrencia ya no
    # condiciona el orden de la salida.
    for result in results:
        print(format_result(result, color))

    export_note = None
    export_error = None

    if args.output:
        output_format = resolve_output_format(args.output, args.output_format)
        try:
            export_results(
                args.output,
                output_format,
                target,
                results,
                requested=len(ports),
                elapsed=elapsed,
                started_at=started_at,
                finished_at=finished_at,
                threads=args.threads,
                timeout=args.timeout,
                banner_enabled=args.banner,
                interrupted=interrupted,
            )
        except ScannerError as exc:
            export_error = str(exc)
        else:
            export_note = f"{args.output} ({output_format.upper()})"

    print_summary(
        results,
        len(ports),
        elapsed,
        color,
        interrupted,
        export_note,
    )

    if export_error:
        print(f"[error] {export_error}", file=sys.stderr)
        return 1

    return 130 if interrupted else 0


if __name__ == "__main__":
    sys.exit(main())
