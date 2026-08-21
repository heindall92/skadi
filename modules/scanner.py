# modules/scanner.py
import shlex
import subprocess
import os
import sys
import time
import shutil
import ssl
import threading
import urllib.request
from concurrent.futures import ThreadPoolExecutor, as_completed
from urllib.parse import urlsplit
from modules.colors import Colors
from modules.ai_agent import AIAgent
from tools.tool_defs import TOOLS, CUSTOM_CHECKS


class ProgressDisplay:
    """Barra de progreso animada con spinner, porcentaje, ETA y mensaje de estado."""

    SYMBOLS = ['⠋', '⠙', '⠹', '⠸', '⠼', '⠴', '⠦', '⠧', '⠇', '⠏']

    def __init__(self, total_steps, label="Escaneando"):
        self.total = max(total_steps, 1)
        self.current = 0
        self.label = label
        self.start_time = time.time()
        self.running = False
        self.thread = None
        self.lock = threading.Lock()
        self.status_msg = "Inicializando..."

    def _get_bar(self, pct, width=28):
        filled = int(pct * width)
        bar = ''
        for i in range(width):
            if i < filled:
                bar += '━'
            elif i == filled and filled < width:
                bar += '╋'
            else:
                bar += '─'
        return bar

    @staticmethod
    def _format_time(seconds):
        if seconds < 60:
            return f"{seconds:.0f}s"
        m, s = divmod(int(seconds), 60)
        if m < 60:
            return f"{m}m {s}s"
        h, m = divmod(m, 60)
        return f"{h}h {m}m"

    def _render(self):
        with self.lock:
            elapsed = time.time() - self.start_time
            pct = min(1.0, max(0.0, self.current / self.total))
            eta = (elapsed / pct) - elapsed if pct > 0.01 else 0
            eta_str = f" ETA {self._format_time(eta)}" if eta > 0 else ""
            spinner = self.SYMBOLS[int(time.time() * 8) % len(self.SYMBOLS)]
            bar = self._get_bar(pct)
            line = (
                f"\r{Colors.CYAN}{spinner}{Colors.ENDC} "
                f"{Colors.BOLD}{pct * 100:5.1f}%{Colors.ENDC} "
                f"┃{Colors.OKBLUE}{bar}{Colors.ENDC}┃ "
                f"[{self.current}/{self.total}] "
                f"{Colors.DARKGREY}{self._format_time(elapsed)}{eta_str}{Colors.ENDC}"
            )
            sys.stdout.write(line)
            sys.stdout.flush()

    def update(self, step=1, status=None):
        with self.lock:
            self.current = min(self.current + step, self.total)
            if status:
                self.status_msg = status

    def set_status(self, status):
        with self.lock:
            self.status_msg = status

    def start(self):
        self.running = True
        self.start_time = time.time()
        self.thread = threading.Thread(target=self._animate, daemon=True)
        self.thread.start()

    def _animate(self):
        while self.running:
            self._render()
            time.sleep(0.08)
        self._render()
        sys.stdout.write('\n')
        sys.stdout.flush()

    def stop(self):
        self.running = False
        if self.thread:
            self.thread.join(timeout=0.5)
        elapsed = time.time() - self.start_time
        bar = self._get_bar(1.0)
        print(
            f"\r{Colors.GREEN}✓{Colors.ENDC} "
            f"{Colors.BOLD}100.0%{Colors.ENDC} "
            f"┃{Colors.GREEN}{bar}{Colors.ENDC}┃ "
            f"[{self.current}/{self.total}] "
            f"{Colors.DARKGREY}{self._format_time(elapsed)}{Colors.ENDC}"
        )


class Scanner:
    # Marcadores universales de error de uso de CLI: si aparecen, la salida
    # NO es evidencia de vulnerabilidad (el comando ni siquiera se ejecutó bien).
    # Se aplican a cualquier herramienta externa, antes que los keywords positivos.
    _UNIVERSAL_NEGATIVES = [
        "usage:", "incorrect usage", "invalid value", "url scheme not specified",
        "unknown flag", "no such option", "flag needs an argument",
    ]

    def __init__(self, target, args, agent=None):
        self.target = self._normalize_target(target)
        self.host = self.target.split(':')[0]
        self.args = args
        self.agent = agent
        self.results = {
            'target': self.target,
            'timestamp': time.strftime('%Y-%m-%d %H:%M:%S'),
            'stats': {'total': 0, 'skipped': 0, 'vulns_found': 0},
            'findings': [],
            'scan_elapsed': ''
        }
        self.quiet = args.quiet
        self._scheme = None  # esquema HTTP(S) detectado, cacheado entre checks
        self._select_checks(getattr(args, 'checks', None))
        self.progress = None

    def _select_checks(self, only):
        """Filtra herramientas/checks por ids si se pasa --checks."""
        if not only:
            self.tools, self.custom = TOOLS, CUSTOM_CHECKS
        else:
            requested = [i.strip() for i in only.split(',') if i.strip()]
            valid = {t['id'] for t in TOOLS} | {c['id'] for c in CUSTOM_CHECKS}
            unknown = sorted(set(requested) - valid)
            if unknown:
                print(f"{Colors.WARNING}  [!] Checks desconocidos ignorados: {', '.join(unknown)}{Colors.ENDC}")
                print(f"     Usa: {Colors.OKBLUE}skadi list-checks{Colors.ENDC}")
            self.tools = [t for t in TOOLS if t['id'] in requested]
            self.custom = [c for c in CUSTOM_CHECKS if c['id'] in requested]
        self.total_checks = len(self.tools) + len(self.custom)

    def _normalize_target(self, target):
        if not target.startswith('http'):
            target = f'http://{target}'
        parsed = urlsplit(target)
        host = parsed.netloc if parsed.netloc else parsed.path
        if host.startswith('www.'):
            host = host[4:]
        return host

    @staticmethod
    def list_checks(lang='es'):
        t = {
            'es': {'header': 'SKADI - Comprobaciones Disponibles:',
                   'external': 'Herramientas externas', 'custom': 'Checks personalizados'},
            'en': {'header': 'SKADI - Available Checks:',
                   'external': 'External tools', 'custom': 'Custom checks'},
        }[lang if lang in ('es', 'en') else 'es']
        print(f"\n{Colors.BOLD}{t['header']}{Colors.ENDC}\n")
        print(f"{Colors.HEADER}{t['external']} ({len(TOOLS)}):{Colors.ENDC}")
        for tool in TOOLS:
            sev = Colors.SEVERITY.get(tool['severity'], tool['severity'])
            time_icon = {'short': '⚡', 'medium': '⏳', 'long': '🐢'}.get(tool['time_estimate'], '❓')
            print(f"  {time_icon} {tool['id']:25s} [{sev:10s}] {tool['name']}")
        print(f"\n{Colors.HEADER}{t['custom']} ({len(CUSTOM_CHECKS)}):{Colors.ENDC}")
        for c in CUSTOM_CHECKS:
            sev = Colors.SEVERITY.get(c['severity'], c['severity'])
            print(f"  🛠️  {c['id']:25s} [{sev:10s}] {c['name']}")

    @staticmethod
    def _check_tool(tool_name):
        return shutil.which(tool_name) is not None

    def _check_connectivity(self):
        try:
            result = subprocess.run(
                ['ping', '-c', '2', '-W', '3', self.host],
                capture_output=True, text=True, timeout=10
            )
            return result.returncode == 0
        except Exception:
            return False

    # ─────────────────────────────────────────────────────────
    # Ejecución de herramientas externas
    # ─────────────────────────────────────────────────────────
    def _run_external_tool(self, tool_def):
        start_t = time.time()
        result = {
            'id': tool_def['id'], 'name': tool_def['name'],
            'severity': tool_def['severity'], 'owasp': tool_def.get('owasp', 'N/A'),
            'cwe': tool_def.get('cwe', 'N/A'), 'description': tool_def['description'],
            'remediation': tool_def['remediation'], 'vulnerable': False,
            'raw_output': '', 'evidence': '', 'duration': 0
        }
        if not self._check_tool(tool_def['required_tool']):
            result['skipped'] = True
            result['reason'] = f"Herramienta '{tool_def['required_tool']}' no instalada"
            if not self.quiet and self.progress:
                self.progress.set_status(f"{Colors.WARNING}⏭ {tool_def['name']} (no instalada){Colors.ENDC}")
            return result

        cmd = tool_def['cmd'].format(target=self.target, target_host=self.host,
                                     target_url=self._base_url())
        if not self.quiet and self.progress:
            self.progress.set_status(f"{Colors.OKBLUE}→ {tool_def['name']}{Colors.ENDC}")

        tool_timeout = tool_def.get('timeout', getattr(self.args, 'tool_timeout', 300))

        try:
            proc = subprocess.run(shlex.split(cmd), capture_output=True, text=True,
                                  timeout=tool_timeout)
            result['duration'] = round(time.time() - start_t, 1)
            output = proc.stdout + proc.stderr
            result['raw_output'] = output

            # Marcadores negativos (específicos de la tool + universales de CLI):
            # se evalúan ANTES que los positivos para no marcar vulnerable con
            # substrings ambiguos o salidas de error/ayuda.
            out_l = output.lower()
            negatives = list(tool_def.get('negative_keywords', [])) + self._UNIVERSAL_NEGATIVES
            neg_hit = next((m for m in negatives if m in out_l), None)
            if neg_hit:
                result['reason'] = f"Evidencia negativa detectada: '{neg_hit}'"
            elif tool_def['failure_detection'] == 'keyword':
                if any(k.lower() in out_l for k in tool_def['keywords']):
                    result['vulnerable'] = True
                    result['evidence'] = self._extract_evidence(output, tool_def['keywords'])
            elif tool_def['failure_detection'] == 'parsing':
                lines = [l.strip() for l in output.split('\n') if l.strip()]
                relevant = [l for l in lines if any(k.lower() in l.lower() for k in tool_def['keywords'])]
                if relevant:
                    result['vulnerable'] = True
                    result['evidence'] = '\n'.join(relevant[:10])

        except subprocess.TimeoutExpired:
            result['skipped'] = True
            result['reason'] = f'Timeout ({tool_timeout}s)'
            if not self.quiet and self.progress:
                self.progress.set_status(f"{Colors.WARNING}⏭ {tool_def['name']} (timeout){Colors.ENDC}")
        except Exception as e:
            result['skipped'] = True
            result['reason'] = str(e)

        return result

    def _base_url(self):
        """URL base del target usando el esquema detectado (https por defecto)."""
        scheme = self._scheme or 'https'
        return f"{scheme}://{self.target}"

    def _ssl_ctx(self):
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        return ctx

    # ─────────────────────────────────────────────────────────
    # Checks personalizados (HTTP)
    # ─────────────────────────────────────────────────────────
    def _fetch_headers(self, timeout=15):
        """GET al target probando https y luego http; cachea el esquema."""
        schemes = ('https', 'http') if self._scheme is None else (self._scheme,)
        last_err = None
        for scheme in schemes:
            url = f"{scheme}://{self.target}"
            try:
                req = urllib.request.Request(url)
                resp = urllib.request.urlopen(req, context=self._ssl_ctx(), timeout=timeout)
                self._scheme = scheme
                return url, dict(resp.headers)
            except Exception as e:
                last_err = e
        return None, last_err

    def _check_ocsp_stapling(self, check_def, result, start_t):
        """Verifica OCSP stapling en el handshake TLS con openssl s_client -status.
        Vulnerable (configuración deficiente) si el servidor NO envía respuesta OCSP."""
        try:
            host = self.host
            conn = self.target if ':' in self.target else f"{self.target}:443"
            proc = subprocess.run(
                ['openssl', 's_client', '-connect', conn, '-status', '-servername', host],
                input='', capture_output=True, text=True, timeout=15,
            )
            out = (proc.stdout or '') + (proc.stderr or '')
            result['raw_output'] = out
            out_l = out.lower()
            if proc.returncode != 0 or ('connect:' in out_l and 'refused' in out_l) \
                    or 'unable to connect' in out_l or 'no such file' in out_l:
                result['skipped'] = True
                result['reason'] = f'No se pudo completar el handshake TLS: {out.strip()[:200]}'
            elif ('ocsp response status: successful' not in out_l
                    and 'ocsp response: successful' not in out_l):
                result['vulnerable'] = True
                result['evidence'] = ('OCSP stapling no habilitado: el servidor no envía '
                                      'respuesta OCSP en el handshake TLS')
            else:
                result['evidence'] = ('OCSP stapling habilitado: el servidor envía respuesta '
                                      'OCSP en el handshake TLS')
        except subprocess.TimeoutExpired:
            result['skipped'] = True
            result['reason'] = 'Timeout (15s) verificando OCSP stapling'
        except Exception as e:
            result['skipped'] = True
            result['reason'] = str(e)
        result['duration'] = round(time.time() - start_t, 1)
        return result

    def _run_custom_check(self, check_def):
        start_t = time.time()
        result = {
            'id': check_def['id'], 'name': check_def['name'],
            'severity': check_def['severity'], 'owasp': check_def.get('owasp', 'N/A'),
            'cwe': check_def.get('cwe', 'N/A'), 'description': check_def['description'],
            'remediation': check_def['remediation'], 'vulnerable': False,
            'raw_output': '', 'evidence': '', 'custom_check': True, 'duration': 0
        }

        if not self.quiet and self.progress:
            self.progress.set_status(f"{Colors.MAGENTA}🛠️  {check_def['name']}{Colors.ENDC}")

        cid = check_def['id']
        # Check TLS puro (openssl s_client): no necesita cabeceras HTTP.
        if cid == 'ssl_ocsp_stapling':
            return self._check_ocsp_stapling(check_def, result, start_t)

        base_url, headers = self._fetch_headers()
        if headers is None:
            result['skipped'] = True
            result['reason'] = f"No se pudo conectar con {self.target}: {headers}"
            result['duration'] = round(time.time() - start_t, 1)
            return result

        result['raw_output'] = str(headers)

        if cid == 'http_methods':
            try:
                req = urllib.request.Request(base_url, method='OPTIONS')
                resp = urllib.request.urlopen(req, context=self._ssl_ctx(), timeout=10)
                headers2 = dict(resp.headers)
                allow = headers2.get('Allow', headers2.get('Public', ''))
                dangerous = {'PUT', 'DELETE', 'TRACE', 'CONNECT'}
                found = dangerous.intersection(set(allow.upper().replace(' ', '').split(',')))
                if found:
                    result['vulnerable'] = True
                    result['evidence'] = f"Métodos peligrosos: {', '.join(sorted(found))}"
            except Exception as e:
                result['raw_output'] += f"\n[OPTIONS] {e}"
        elif cid == 'clickjacking':
            if not headers.get('X-Frame-Options', ''):
                result['vulnerable'] = True
                result['evidence'] = 'Cabecera X-Frame-Options ausente'
        elif cid == 'hsts':
            if not headers.get('Strict-Transport-Security', ''):
                result['vulnerable'] = True
                result['evidence'] = 'Cabecera Strict-Transport-Security ausente'
        elif cid == 'cors':
            acao = headers.get('Access-Control-Allow-Origin', '')
            if acao == '*' or acao == 'null':
                result['vulnerable'] = True
                result['evidence'] = f"CORS mal configurado: Access-Control-Allow-Origin: {acao}"
        elif cid == 'server_banner':
            server = headers.get('Server', '')
            if server:
                result['vulnerable'] = True
                result['evidence'] = f"Banner del servidor expuesto: {server}"
        elif cid == 'cookie_secure':
            cookies = headers.get('Set-Cookie', '')
            if cookies:
                issues = []
                # Simple split: evita partir por comas dentro de Expires/Max-Age
                for part in cookies.split(';'):
                    part = part.strip()
                    if '=' in part and part.split('=', 1)[0].strip().lower() not in (
                            'expires', 'max-age', 'path', 'domain', 'samesite', 'secure', 'httponly'):
                        name = part.split('=', 1)[0].strip()
                        if 'Secure' not in cookies:
                            issues.append(f"{name} sin flag Secure")
                        if 'HttpOnly' not in cookies:
                            issues.append(f"{name} sin flag HttpOnly")
                if issues:
                    result['vulnerable'] = True
                    result['evidence'] = '\n'.join(dict.fromkeys(issues))[:500]

        result['duration'] = round(time.time() - start_t, 1)
        return result

    # ─────────────────────────────────────────────────────────
    # Modo agente adaptativo: la IA decide qué herramientas lanzar
    # ─────────────────────────────────────────────────────────
    def _agent_catalog(self):
        """Catálogo unificado de herramientas+checks para las decisiones de la IA."""
        catalog = []
        for t in self.tools:
            catalog.append({'id': t['id'], 'name': t['name'], 'severity': t['severity'],
                            'time_estimate': t.get('time_estimate', 'medium'),
                            'description': t.get('description', '')})
        for c in self.custom:
            catalog.append({'id': c['id'], 'name': c['name'], 'severity': c['severity'],
                            'time_estimate': 'short', 'description': c.get('description', '')})
        return catalog

    def run_adaptive(self):
        scan_start = time.time()
        self._print_header("AGENT")

        if not self.args.skip_ping:
            print(f"{Colors.HEADER}┌─ Fase 1/4: Conectividad ───────────────┐{Colors.ENDC}")
            conn = self._check_connectivity()
            status = f"{Colors.GREEN}✓ OK{Colors.ENDC}" if conn else f"{Colors.WARNING}! Sin respuesta (continuando){Colors.ENDC}"
            print(f"  Ping → {status}")

        missing = sorted(set(t['required_tool'] for t in self.tools if not self._check_tool(t['required_tool'])))
        if missing:
            print(f"{Colors.WARNING}  [!] Herramientas no instaladas ({len(missing)}):{Colors.ENDC}")
            for m in missing:
                print(f"     {Colors.DARKGREY}sudo apt install {m} -y{Colors.ENDC}")

        agent = self.agent or AIAgent(base_url=getattr(self.args, 'ollama_url', None),
                                       model=getattr(self.args, 'model', None),
                                       lang=getattr(self.args, 'lang', 'es'),
                                       verbose=not self.quiet)
        self.agent = agent

        catalog = self._agent_catalog()
        item_map = {t['id']: (t, False) for t in self.tools}
        item_map.update({c['id']: (c, True) for c in self.custom})
        run_ids = []
        adaptive_plan = []

        # Etapa 1: reconocimiento inicial decidido por la IA (o reglas locales)
        print(f"\n{Colors.HEADER}┌─ Fase 2/4: Reconocimiento inicial (IA) ─┐{Colors.ENDC}")
        stage1 = agent.adaptive_stage1(catalog, catalog, target=self.target)
        stage1_ids = [i for i in stage1['tools'] if i in item_map]
        print(f"  {Colors.MAGENTA}🤖 IA:{Colors.ENDC} {stage1['reasoning']}")
        print(f"  {Colors.OKBLUE}→ Lote 1: {', '.join(stage1_ids) or '(vacío)'}{Colors.ENDC}")

        self.progress = ProgressDisplay(len(stage1_ids) + 1, "Agente adaptativo")
        self.progress.start()
        batch1 = self._run_batch([item_map[i] for i in stage1_ids])
        self.results['findings'].extend(batch1)
        run_ids.extend(stage1_ids)
        adaptive_plan.append({'stage': 1, 'tools': stage1_ids, 'reasoning': stage1['reasoning']})

        # Etapa 2: siguiente lote según la evidencia del reconocimiento
        print(f"\n{Colors.HEADER}┌─ Fase 3/4: Decisión adaptativa (IA) ────┐{Colors.ENDC}")
        summaries = [AIAgent._finding_summary(f) for f in batch1]
        stage2 = agent.adaptive_next(catalog, summaries, run_ids, target=self.target)
        stage2_ids = [i for i in stage2['tools'] if i in item_map]
        if stage2['reasoning']:
            print(f"  {Colors.MAGENTA}🤖 IA:{Colors.ENDC} {stage2['reasoning']}")
        if stage2['skip']:
            print(f"  {Colors.WARNING}⏭  IA descarta: {', '.join(stage2['skip'])} — {stage2['skip_reason']}{Colors.ENDC}")
        print(f"  {Colors.OKBLUE}→ Lote 2: {', '.join(stage2_ids) or '(nada que lanzar)'}{Colors.ENDC}")

        if stage2_ids:
            self.progress.total += len(stage2_ids)
            batch2 = self._run_batch([item_map[i] for i in stage2_ids])
            self.results['findings'].extend(batch2)
            run_ids.extend(stage2_ids)
        adaptive_plan.append({'stage': 2, 'tools': stage2_ids, 'reasoning': stage2['reasoning'],
                              'skip': stage2.get('skip', []), 'skip_reason': stage2.get('skip_reason', '')})

        self.progress.update()
        self.progress.stop()

        elapsed = time.time() - scan_start
        self.results['scan_elapsed'] = self._format_time(elapsed)
        self.results['stats']['total'] = len(run_ids)
        self.results['stats']['skipped'] = sum(1 for f in self.results['findings'] if f.get('skipped'))

        # Análisis final con IA
        print(f"\n{Colors.HEADER}┌─ Fase 4/4: Análisis con IA ──────────────┐{Colors.ENDC}")
        agent.analyze(self.results)
        self.results['ai_analysis']['adaptive_plan'] = adaptive_plan

        self._print_summary(elapsed, agent=True)
        return self.results

    def _print_summary(self, elapsed, agent=False):
        print(f"\n{Colors.BOLD}{'═'*62}{Colors.ENDC}")
        print(f"  {Colors.GREEN}✓{Colors.ENDC} Scan completado en {Colors.BOLD}{self._format_time(elapsed)}{Colors.ENDC}")
        print(f"  {Colors.CYAN}📊{Colors.ENDC} Total: {Colors.BOLD}{self.results['stats']['total']}{Colors.ENDC} checks")
        print(f"  {Colors.WARNING}⏭  Saltados: {Colors.BOLD}{self.results['stats']['skipped']}{Colors.ENDC}")
        if self.results['stats']['vulns_found'] > 0:
            print(f"  {Colors.FAIL}🔴 Vulnerabilidades: {Colors.BOLD}{self.results['stats']['vulns_found']}{Colors.ENDC}")
        else:
            print(f"  {Colors.GREEN}✅ Vulnerabilidades: 0{Colors.ENDC}")
        if agent:
            ai = self.results.get('ai_analysis', {})
            print(f"  {Colors.MAGENTA}🤖{Colors.ENDC} Riesgo IA: {Colors.BOLD}{ai.get('risk_score', '?')}/100{Colors.ENDC} "
                  f"({ai.get('risk_level', '?')}) · {ai.get('engine', '')}")
        print(f"{Colors.BOLD}{'═'*62}{Colors.ENDC}")

    def _print_header(self, mode="SCAN"):
        print(f"\n{Colors.BOLD}{Colors.CYAN}╔{'═'*60}╗{Colors.ENDC}")
        print(f"{Colors.BOLD}{Colors.CYAN}║{'':>14}⚔  SKADI {mode}  ⚔{'':>14}║{Colors.ENDC}")
        print(f"{Colors.BOLD}{Colors.CYAN}╚{'═'*60}╝{Colors.ENDC}")
        print(f"\n{Colors.DARKGREY}  Target: {Colors.OKBLUE}{self.target}{Colors.ENDC}")
        print(f"{Colors.DARKGREY}  Checks: {Colors.OKBLUE}{self.total_checks}{Colors.ENDC}")
        print(f"{Colors.DARKGREY}  Threads: {Colors.OKBLUE}{self.args.threads}{Colors.ENDC}\n")

    def _run_batch(self, items):
        """Ejecuta un lote de items [(def, is_custom)] en paralelo, actualizando progreso."""
        results = []
        with ThreadPoolExecutor(max_workers=self.args.threads) as executor:
            def job(item):
                d, is_custom = item
                return self._run_custom_check(d) if is_custom else self._run_external_tool(d)
            future_map = {executor.submit(job, item): item for item in items}
            for future in as_completed(future_map):
                try:
                    r = future.result()
                except Exception as e:
                    # Nunca dejar que un fallo interno mate el escaneo completo
                    d, is_custom = future_map[future]
                    r = {
                        'id': d['id'], 'name': d['name'],
                        'severity': d.get('severity', 'INFO'),
                        'owasp': d.get('owasp', 'N/A'), 'cwe': d.get('cwe', 'N/A'),
                        'description': d.get('description', ''),
                        'remediation': d.get('remediation', ''),
                        'vulnerable': False, 'skipped': True,
                        'reason': f'Error interno: {e}',
                        'raw_output': '', 'evidence': '', 'duration': 0,
                        'custom_check': is_custom,
                    }
                results.append(r)
                if r.get('vulnerable'):
                    self.results['stats']['vulns_found'] += 1
                if self.progress:
                    self.progress.update()
        return results

    def run(self):
        scan_start = time.time()

        self._print_header("SCAN")

        if not self.args.skip_ping:
            print(f"{Colors.HEADER}┌─ Fase 1/3: Conectividad ───────────────┐{Colors.ENDC}")
            conn = self._check_connectivity()
            status = f"{Colors.GREEN}✓ OK{Colors.ENDC}" if conn else f"{Colors.WARNING}! Sin respuesta (continuando){Colors.ENDC}"
            print(f"  Ping → {status}")

        print(f"\n{Colors.HEADER}┌─ Fase 2/3: Herramientas externas ───────┐{Colors.ENDC}")

        missing = sorted(set(t['required_tool'] for t in self.tools if not self._check_tool(t['required_tool'])))
        if missing:
            print(f"{Colors.WARNING}  [!] Herramientas no instaladas ({len(missing)}):{Colors.ENDC}")
            for m in missing:
                print(f"     {Colors.DARKGREY}sudo apt install {m} -y{Colors.ENDC}")

        self.progress = ProgressDisplay(self.total_checks, "Escaneando")
        self.progress.start()

        self.results['findings'].extend(self._run_batch([(t, False) for t in self.tools]))

        print(f"\n{Colors.HEADER}┌─ Fase 3/3: Checks personalizados ──────┐{Colors.ENDC}")
        self.results['findings'].extend(self._run_batch([(c, True) for c in self.custom]))

        self.progress.stop()

        elapsed = time.time() - scan_start
        self.results['scan_elapsed'] = self._format_time(elapsed)
        self.results['stats']['total'] = self.total_checks
        self.results['stats']['skipped'] = sum(1 for f in self.results['findings'] if f.get('skipped'))

        self._print_summary(elapsed)
        return self.results

    @staticmethod
    def _format_time(seconds):
        h, r = divmod(int(seconds), 3600)
        m, s = divmod(r, 60)
        if h:
            return f"{h}h {m}m {s}s"
        if m:
            return f"{m}m {s}s"
        return f"{s}s"

    @staticmethod
    def _extract_evidence(output, keywords):
        lines = output.split('\n')
        evidence = []
        for line in lines:
            if any(k.lower() in line.lower() for k in keywords):
                evidence.append(line.strip())
        return '\n'.join(evidence[:15])
