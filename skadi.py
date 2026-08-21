#!/usr/bin/env python3
# -*- coding: utf-8 -*-
#   _____ __ __ ___    ____  ____
#  / ___// //_//   |  / __ \\/  _/
#  \\__ \\/ ,<  / /| | / / / // /
# ___/ / /| |/ ___ |/ /_/ // /
#/____/_/ |_/_/  |_/_____/___/
#
# SKADI - Multi-Tool Web Vulnerability Scanner
# Clon moderno de RapidScan + motor de IA (Ollama) + heurística AD (mindmap OCD)
#
# CLI con subcomandos: scan, list-checks, version
# Compatibilidad: `skadi <target>` equivale a `skadi scan <target>`
import sys
import argparse
import signal
import time

from modules import __version__ as VERSION
from modules.colors import Colors
from modules.config import Config, ConfigError
from modules.exitcodes import (
    EXIT_OK, EXIT_ERROR, EXIT_USAGE, EXIT_CONFIG_ERROR, EXIT_INTERRUPTED,
)
from modules.logger import Logger
from modules.scanner import Scanner
from modules.reporter import Reporter
from modules.ai_agent import AIAgent

SUBCOMMANDS = ('scan', 'list-checks', 'version')

BANNER = f"""
{Colors.BOLD}{Colors.CYAN}
   _____ __ __ ___    ____  ____
  / ___// //_//   |  / __ \\/  _/
  \\__ \\/ ,<  / /| | / / / // /
 ___/ / /| |/ ___ |/ /_/ // /
/____/_/ |_/_/  |_/_____/___/
{Colors.ENDC}
{Colors.YELLOW}SKADI v{VERSION} - Multi-Tool Web Vulnerability Scanner{Colors.ENDC}
{Colors.DARKGREY}Inspirado en RapidScan | Motor IA: Ollama | Heurística: mindmap AD (OCD){Colors.ENDC}
{Colors.DARKGREY}Uso autorizado exclusivamente sobre sistemas propios o con permiso{Colors.ENDC}
"""


def _on_sigint(sig, frame):
    print(f"\n{Colors.WARNING}[!] Escaneo interrumpido por el usuario.{Colors.ENDC}")
    sys.exit(EXIT_INTERRUPTED)


signal.signal(signal.SIGINT, _on_sigint)


def build_parser():
    parser = argparse.ArgumentParser(
        prog='skadi',
        description="SKADI - Multi-Tool Web Vulnerability Scanner",
        epilog=(
            "Ejemplos:\n"
            "  skadi example.com -f html --ai\n"
            "  skadi scan example.com --ai-adaptive --model llama3.1\n"
            "  skadi list-checks\n"
            "  skadi scan 127.0.0.1:8000 --checks clickjacking,hsts --skip-ping\n"
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument('--version', action='version', version=f"SKADI {VERSION}")
    parser.add_argument('--list-checks', action='store_true',
                        help='Listar las comprobaciones disponibles y salir (sintaxis clásica)')
    parser.add_argument('--lang', choices=['es', 'en'], default='es',
                        help='Idioma de salida (default: es)')

    sub = parser.add_subparsers(dest='command', metavar='<comando>')
    sub.add_parser('version', help='Mostrar la versión y salir')

    lp = sub.add_parser('list-checks', help='Listar todas las comprobaciones disponibles')
    lp.add_argument('--lang', choices=['es', 'en'], default='es', help='Idioma de la lista (default: es)')

    scan = sub.add_parser('scan', help='Ejecutar un escaneo de vulnerabilidades (comportamiento por defecto)')
    scan.add_argument('target', help='Dominio o IP objetivo')
    scan.add_argument('-o', '--output', default=None, help='Directorio para reportes (default: config/output)')
    scan.add_argument('-f', '--format', default=None,
                      help='Formato del reporte: json, html, txt, all o varios separados por coma (default: all)')
    scan.add_argument('-q', '--quiet', action='store_true', default=None, help='Modo silencioso (menos output)')
    scan.add_argument('--skip-ping', action='store_true', default=None,
                      help='Saltar verificación de conectividad')
    scan.add_argument('--threads', type=int, default=None, help='Hilos concurrentes (default: 5)')
    scan.add_argument('--checks', default=None, metavar='ID1,ID2',
                      help='Solo ejecutar estos checks (ids separados por coma)')
    scan.add_argument('--list-checks', action='store_true', help='Listar los checks disponibles y salir')

    ia = scan.add_argument_group('Inteligencia Artificial (Ollama)')
    ia.add_argument('--ai', action='store_true',
                    help='Análisis inteligente post-escaneo: triaje de falsos positivos, risk score, resumen y remediación')
    ia.add_argument('--ai-adaptive', action='store_true',
                    help='Modo agente adaptativo: la IA decide qué herramientas lanzar según el reconocimiento previo')
    ia.add_argument('--ask', action='store_true',
                    help='Chat interactivo sobre los resultados del escaneo tras generar el reporte')
    ia.add_argument('--model', default=None, help='Modelo Ollama (default: llama3.1)')
    ia.add_argument('--ollama-url', default=None, help='URL del servidor Ollama (default: http://localhost:11434)')
    ia.add_argument('--lang', choices=['es', 'en'], default=None, help='Idioma del análisis IA (default: es)')
    return parser


def chat_session(agent, results):
    """Bucle interactivo de preguntas sobre los resultados (modo --ask)."""
    print(f"\n{Colors.HEADER}┌─ Chat IA sobre el escaneo ─────────────────┐{Colors.ENDC}")
    print(f"{Colors.DARKGREY}  {agent._t('ask_hint')}{Colors.ENDC}")
    while True:
        try:
            line = input(f"\n{Colors.MAGENTA}🤖{Colors.ENDC} {Colors.BOLD}tú >{Colors.ENDC} ").strip()
        except (EOFError, KeyboardInterrupt):
            print()
            break
        if not line:
            continue
        if line.lower() in (agent._t('ask_bye'), agent._t('ask_exit'), agent._t('ask_quit'),
                            'salir', 'exit', 'quit', 'q'):
            break
        print(f"{Colors.CYAN}SKADI-AI >{Colors.ENDC}")
        try:
            print(agent.answer_question(line, results))
        except Exception as e:
            print(f"{Colors.FAIL}[!] Error: {e}{Colors.ENDC}")


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)

    # Compatibilidad con la sintaxis clásica: `skadi <target> ...` -> `skadi scan <target> ...`
    if argv and argv[0] not in SUBCOMMANDS and not argv[0].startswith('-'):
        argv.insert(0, 'scan')

    parser = build_parser()
    args = parser.parse_args(argv)

    # ── Subcomandos simples ─────────────────────────────────
    if args.command == 'version':
        print(f"SKADI {VERSION}")
        return EXIT_OK
    if args.command == 'list-checks':
        Scanner.list_checks(lang=args.lang)
        return EXIT_OK
    if args.command is None:
        if getattr(args, 'list_checks', False):
            Scanner.list_checks()
            return EXIT_OK
        parser.print_help()
        return EXIT_USAGE

    # ── Comando scan ────────────────────────────────────────
    if args.list_checks:
        Scanner.list_checks()
        return EXIT_OK

    try:
        cfg = Config(overrides={
            'ollama_url': args.ollama_url,
            'ollama_model': args.model,
            'lang': args.lang,
            'output_dir': args.output,
            'report_format': args.format,
            'threads': args.threads,
            'quiet': args.quiet,
            'skip_ping': args.skip_ping,
        })
    except ConfigError as e:
        print(f"{Colors.FAIL}[!] Error de configuración: {e}{Colors.ENDC}")
        return EXIT_CONFIG_ERROR

    cfg.apply_to_args(args)
    log = Logger(quiet=args.quiet)
    if cfg.sources and not args.quiet:
        log.debug(f"Config: {cfg.path} (fuentes: {', '.join(cfg.sources)})")

    print(BANNER)

    target = args.target.lower().strip()
    if not target:
        print(f"{Colors.FAIL}[!] Error: Debes especificar un objetivo.{Colors.ENDC}")
        return EXIT_USAGE

    use_ai = args.ai or args.ai_adaptive or args.ask
    agent = None
    if use_ai:
        print(f"{Colors.DARKGREY}  [IA] Buscando Ollama en {args.ollama_url}...{Colors.ENDC}")
        agent = AIAgent(base_url=args.ollama_url, model=args.model, lang=args.lang,
                        timeout=args.ollama_timeout, verbose=not args.quiet)
        if args.ai_adaptive and not agent.available:
            print(f"{Colors.WARNING}  [!] Ollama no disponible: el modo agente usará decisiones basadas en reglas.{Colors.ENDC}")

    scanner = Scanner(target, args, agent=agent)
    start_time = time.time()
    try:
        results = scanner.run_adaptive() if args.ai_adaptive else scanner.run()
    except KeyboardInterrupt:
        return EXIT_INTERRUPTED
    except Exception as e:
        print(f"{Colors.FAIL}[!] Error durante el escaneo: {e}{Colors.ENDC}")
        return EXIT_ERROR
    elapsed = time.time() - start_time

    if args.ai and not args.ai_adaptive:
        print(f"\n{Colors.HEADER}┌─ Análisis con IA ─────────────────────────┐{Colors.ENDC}")
        agent.analyze(results)

    try:
        reporter = Reporter(results, args)
        report_files = reporter.generate()
    except OSError as e:
        print(f"{Colors.FAIL}[!] No se pudo escribir el reporte: {e}{Colors.ENDC}")
        return EXIT_ERROR

    print(f"\n{Colors.BOLD}{'='*60}{Colors.ENDC}")
    print(f"{Colors.GREEN}[✓] Escaneo completado en {scanner._format_time(elapsed)}{Colors.ENDC}")
    if results.get('ai_analysis'):
        ai = results['ai_analysis']
        print(f"{Colors.MAGENTA}[🤖] Riesgo IA: {ai.get('risk_score', '?')}/100 ({ai.get('risk_level', '?')}) "
              f"· motor: {ai.get('engine', '?')}{Colors.ENDC}")
    print(f"{Colors.CYAN}[*] Reportes generados:{Colors.ENDC}")
    for f in report_files:
        print(f"   {Colors.OKBLUE}→{Colors.ENDC} {f}")
    print(f"{Colors.BOLD}{'='*60}{Colors.ENDC}")

    if args.ask:
        chat_session(agent, results)

    return EXIT_OK


if __name__ == "__main__":
    sys.exit(main())
