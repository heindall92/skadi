# -*- coding: utf-8 -*-
# modules/banner.py
"""Banner premium TrueColor (RGB) para SKADI, estilo corporativo / After Effects.

- Degradado azul eléctrico (cian -> azul profundo) aplicado línea a línea.
- Efecto de revelado (wipe-down) y secuencia de carga animada.
- Modo estático automático si la salida no es una TTY o si --quiet está activo.
"""
import sys
import time


class HexColors:
    """Colores RGB exactos (TrueColor, 24-bit) para terminales modernas."""

    @staticmethod
    def apply(hex_code, text, bold=False):
        hex_code = hex_code.lstrip('#')
        r, g, b = tuple(int(hex_code[i:i + 2], 16) for i in (0, 2, 4))
        fmt = '\033[1m' if bold else ''
        return f"{fmt}\033[38;2;{r};{g};{b}m{text}\033[0m"


_GRADIENT = [
    "#00ffff",  # cian puro (brillo intenso)
    "#00d4ff",
    "#00aeff",
    "#0088ff",  # azul eléctrico medio
    "#0062ff",
    "#003cff",  # azul profundo
]

_ASCII_ART = [
    "      ██████╗ ██╗  ██╗  █████╗  ██████╗  ██╗ ",
    "     ██╔════╝ ██║ ██╔╝ ██╔══██╗ ██╔══██╗ ██║ ",
    "     ███████╗ █████╔╝  ███████║ ██║  ██║ ██║ ",
    "     ╚════██║ ██╔═██╗  ██╔══██║ ██║  ██║ ██║ ",
    "     ███████║ ██║  ██╗ ██║  ██║ ██████╔╝ ██║ ",
    "     ╚══════╝ ╚═╝  ╚═╝ ╚═╝  ╚═╝ ╚═════╝  ╚═╝ ",
]

_SUBTITLE = "      E N T E R P R I S E   S E C U R I T Y   A N A L Y T I C S"

_TASKS = [
    "Establishing secure uplink...",
    "Loading advanced heuristics...",
    "Calibrating threat matrices...",
    "Activating SKADI core engine...",
]


def print_skadi_banner(version, quiet=False):
    """Imprime el banner de SKADI.

    Con salida a TTY y sin --quiet usa la versión animada (revelado + carga).
    En cualquier otro caso (tuberías, redirección, CI, --quiet) imprime la
    versión estática, sin esperas ni animación.
    """
    if quiet or not sys.stdout.isatty():
        _print_static(version)
    else:
        _print_animated(version)


def _print_static(version):
    print("\n")
    for line in _ASCII_ART:
        print(HexColors.apply("#00d4ff", line, bold=True))
    print("\n" + HexColors.apply("#ffffff", _SUBTITLE, bold=True))
    print("      " + HexColors.apply("#0088ff", "━" * 59))
    print("      " + HexColors.apply(
        "#888888", f"v{version} | High-Performance Cyber Intelligence Module"))
    print()


def _print_animated(version):
    print("\n")
    # Efecto de revelado línea por línea (estilo wipe-down)
    for i, line in enumerate(_ASCII_ART):
        print(HexColors.apply(_GRADIENT[i], line, bold=True))
        time.sleep(0.08)

    # Subtítulo estilo corporativo / empresarial
    print("\n" + HexColors.apply("#ffffff", _SUBTITLE, bold=True))
    print("      " + HexColors.apply("#0088ff", "━" * 59))
    print("      " + HexColors.apply(
        "#888888", f"v{version} | High-Performance Cyber Intelligence Module"))
    print("\n")

    # Secuencia de carga estilo interfaz de alta tecnología
    print(HexColors.apply("#00ffff", " [ SYSTEM INITIATION SEQUENCE ]", bold=True))
    print()

    for task in _TASKS:
        sys.stdout.write("  " + HexColors.apply("#0088ff", "▶ ")
                         + HexColors.apply("#dddddd", f"{task:<35} "))
        sys.stdout.flush()
        for _ in range(3):
            sys.stdout.write(HexColors.apply("#00ffff", "• "))
            sys.stdout.flush()
            time.sleep(0.25)
        sys.stdout.write(HexColors.apply("#00ff66", "[ OK ]\n", bold=True))
        time.sleep(0.1)

    print("\n" + HexColors.apply(
        "#00ffff", "  [ SKADI IS ONLINE AND READY FOR INPUT ]", bold=True) + "\n")
