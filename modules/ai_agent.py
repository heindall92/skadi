# modules/ai_agent.py
# Motor de IA para SKADI: análisis post-escaneo + modo agente adaptativo.
# Usa Ollama (https://ollama.com) como backend; si no está disponible,
# degrada con elegancia a un analizador local basado en reglas.
import json
import os
import re
import time
import urllib.request
import urllib.error
from modules.colors import Colors
from modules.heuristics import (
    build_ai_context, build_plan, evaluate as evaluate_paths,
    load_ad_paths, observations_for,
)

DEFAULT_OLLAMA_URL = os.environ.get('SKADI_OLLAMA_URL', 'http://localhost:11434')
DEFAULT_MODEL = os.environ.get('SKADI_OLLAMA_MODEL', 'llama3.1')
PREFERRED_MODELS = ['llama3.1', 'llama3', 'llama3.2', 'qwen2.5', 'mistral', 'gemma2', 'phi3', 'llama2']

SEVERITY_WEIGHT = {'CRITICAL': 25, 'HIGH': 15, 'MEDIUM': 8, 'LOW': 3, 'INFO': 1}

LANG = {
    'es': {
        'engine_ollama': 'Ollama (IA local)',
        'engine_rule': 'análisis local basado en reglas',
        'risk_level_CRITICAL': 'CRÍTICO', 'risk_level_HIGH': 'ALTO',
        'risk_level_MEDIUM': 'MEDIO', 'risk_level_LOW': 'BAJO', 'risk_level_INFO': 'INFO',
        'summary_tpl': ('Se ejecutaron {total} comprobaciones contra {target} en {elapsed}. '
                        'Se detectaron {n} posibles vulnerabilidades ({c} críticas, {h} altas, {m} medias). '
                        'El riesgo global estimado es {score}/100 (nivel {level}). '
                        '{fp} hallazgo(s) se marcaron como posibles falsos positivos y requieren verificación manual.'),
        'summary_ok': ('Se ejecutaron {total} comprobaciones contra {target} en {elapsed} sin '
                       'vulnerabilidades confirmadas. El riesgo global estimado es {score}/100 (nivel {level}). '
                       'Se recomienda mantener el endurecimiento actual y repetir el escaneo periódicamente.'),
        'fp_weak_evidence': 'Evidencia ausente o demasiado corta para confirmar el hallazgo',
        'fp_waf_no': 'La salida indica que no se detectó WAF, el hallazgo es un falso positivo del parseo',
        'fp_waf_err': 'wafw00f falló (error de conexión/SSL o salida incompleta), el hallazgo es un falso positivo del parseo',
        'fp_heartbleed_no': 'La salida de nmap indica "NOT VULNERABLE"',
        'fp_axfr_failed': 'La transferencia de zona falló, el hallazgo es un falso positivo del parseo',
        'fp_sql_not': 'sqlmap indica que el parámetro no es inyectable',
        'fp_usage_error': 'La salida muestra un error de uso del comando, el hallazgo es un falso positivo del parseo',
        'fp_nikto_no': 'Nikto no reportó vulnerabilidades reales',
        'fp_dir_no_status': 'Las líneas encontradas no corresponden a directorios reales (sin código Status)',
        'fp_lfi_no_root': 'No se encontró contenido de /etc/passwd en la respuesta',
        'fp_info_by_design': 'Hallazgo informativo por diseño (detección de tecnología, no una vulnerabilidad)',
        'fp_not_vulnerable': 'La salida de la herramienta indica que el servicio NO es vulnerable al problema',
        'obs_skipped': '{n} herramienta(s) no instaladas o con timeout: el escaneo puede estar incompleto',
        'obs_waf': 'Se detectó un WAF: las pruebas de inyección pueden producir falsos negativos',
        'obs_banner': 'El servidor expone su banner: información útil para el atacante',
        'obs_ssl': 'El servicio HTTPS está presente, priorizar la revisión de TLS',
        'obs_domain': 'El objetivo es un dominio: ampliar con enumeración de subdominios',
        'remediation_general': 'Aplicar parches de seguridad y mantener el software actualizado',
        'remediation_logs': 'Revisar logs de acceso y de errores en busca de intentos de explotación',
        'remediation_headers': 'Endurecer cabeceras de seguridad (CSP, HSTS, X-Frame-Options)',
        'ask_hint': ('Puedes preguntar: "resumen", "riesgo", "falsos positivos", "remediación", '
                     'o el nombre de un hallazgo. Escribe "salir" para terminar.'),
        'ask_resumen': 'resumen', 'ask_riesgo': 'riesgo', 'ask_fp': 'falsos positivos',
        'ask_rem': 'remediación', 'ask_bye': 'salir', 'ask_exit': 'exit', 'ask_quit': 'quit',
    },
    'en': {
        'engine_ollama': 'Ollama (local AI)',
        'engine_rule': 'local rule-based analysis',
        'risk_level_CRITICAL': 'CRITICAL', 'risk_level_HIGH': 'HIGH',
        'risk_level_MEDIUM': 'MEDIUM', 'risk_level_LOW': 'LOW', 'risk_level_INFO': 'INFO',
        'summary_tpl': ('{total} checks were executed against {target} in {elapsed}. '
                        '{n} potential vulnerabilities were detected ({c} critical, {h} high, {m} medium). '
                        'The estimated overall risk is {score}/100 ({level} level). '
                        '{fp} finding(s) were flagged as possible false positives and require manual verification.'),
        'summary_ok': ('{total} checks were executed against {target} in {elapsed} with no confirmed '
                       'vulnerabilities. Estimated overall risk is {score}/100 ({level} level). '
                       'Keep current hardening in place and re-scan periodically.'),
        'fp_weak_evidence': 'Evidence is missing or too short to confirm the finding',
        'fp_waf_no': 'Output shows no WAF detected; the finding is a parsing false positive',
        'fp_waf_err': 'wafw00f failed (connection/SSL error or incomplete output); the finding is a parsing false positive',
        'fp_heartbleed_no': 'nmap output says "NOT VULNERABLE"',
        'fp_axfr_failed': 'Zone transfer failed; the finding is a parsing false positive',
        'fp_sql_not': 'sqlmap reports the parameter is not injectable',
        'fp_usage_error': 'Output shows a command usage error; the finding is a parsing false positive',
        'fp_nikto_no': 'Nikto reported no real vulnerabilities',
        'fp_dir_no_status': 'Matched lines are not real directories (no Status code)',
        'fp_lfi_no_root': 'No /etc/passwd content found in the response',
        'fp_info_by_design': 'Informational finding by design (technology detection, not a vulnerability)',
        'fp_not_vulnerable': 'Tool output indicates the service is NOT vulnerable to the issue',
        'obs_skipped': '{n} tool(s) missing or timed out: the scan may be incomplete',
        'obs_waf': 'A WAF was detected: injection tests may produce false negatives',
        'obs_banner': 'The server exposes its banner: useful information for attackers',
        'obs_ssl': 'HTTPS service is present; prioritize TLS review',
        'obs_domain': 'The target is a domain: expand with subdomain enumeration',
        'remediation_general': 'Apply security patches and keep software up to date',
        'remediation_logs': 'Review access and error logs for exploitation attempts',
        'remediation_headers': 'Harden security headers (CSP, HSTS, X-Frame-Options)',
        'ask_hint': ('You can ask: "summary", "risk", "false positives", "remediation", '
                     'or the name of a finding. Type "quit" to exit.'),
        'ask_resumen': 'summary', 'ask_riesgo': 'risk', 'ask_fp': 'false positives',
        'ask_rem': 'remediation', 'ask_bye': 'quit', 'ask_exit': 'exit', 'ask_quit': 'quit',
    }
}


class OllamaError(Exception):
    pass


class OllamaClient:
    """Cliente HTTP mínimo para la API de Ollama (/api/tags, /api/chat)."""

    def __init__(self, base_url=None, model=None, timeout=180):
        self.base_url = (base_url or DEFAULT_OLLAMA_URL).rstrip('/')
        self.model = model or DEFAULT_MODEL
        self.timeout = timeout

    def _request(self, path, payload=None):
        url = f"{self.base_url}{path}"
        data = json.dumps(payload).encode('utf-8') if payload is not None else None
        req = urllib.request.Request(url, data=data, method='POST' if payload is not None else 'GET')
        req.add_header('Content-Type', 'application/json')
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                raw = resp.read().decode('utf-8', errors='replace')
                if not raw:
                    raise OllamaError('Respuesta vacía de Ollama')
                return json.loads(raw)
        except urllib.error.HTTPError as e:
            raise OllamaError(f"HTTP {e.code}: {e.reason}") from e
        except urllib.error.URLError as e:
            raise OllamaError(f"No se pudo conectar con Ollama en {self.base_url}: {e.reason}") from e
        except (json.JSONDecodeError, UnicodeDecodeError) as e:
            raise OllamaError(f"Respuesta JSON inválida de Ollama: {e}") from e

    def ping(self):
        """Devuelve (ok, modelos_disponibles)."""
        try:
            data = self._request('/api/tags')
            models = [m.get('name', '') for m in data.get('models', [])]
            return True, models
        except OllamaError:
            return False, []

    def resolve_model(self, available):
        """Resuelve el modelo pedido a un nombre real del servidor.

        - Si el catálogo está vacío, devuelve el modelo pedido (se intentará tal cual).
        - Si el usuario pidió 'llama3.1' y el servidor tiene 'llama3.1:latest',
          devuelve el nombre completo real (bug #10): enviar 'llama3.1' a /api/chat
          falla porque Ollama exige el tag completo.
        """
        if not available:
            return self.model
        wanted = self.model
        exact = next((m for m in available if m == wanted or m.startswith(wanted + ':')), None)
        if exact:
            return exact
        for cand in PREFERRED_MODELS:
            match = next((m for m in available if m == cand or m.startswith(cand + ':')), None)
            if match:
                return match
        return None

    def chat(self, messages, system=None, json_mode=True, temperature=0.2):
        msgs = []
        if system:
            msgs.append({'role': 'system', 'content': system})
        msgs.extend(messages)
        payload = {
            'model': self.model,
            'messages': msgs,
            'stream': False,
            'options': {'temperature': temperature, 'num_predict': 1200},
        }
        if json_mode:
            payload['format'] = 'json'
        data = self._request('/api/chat', payload)
        content = data.get('message', {}).get('content', '')
        if json_mode:
            return self._parse_json(content)
        return content.strip()

    @staticmethod
    def _parse_json(content):
        """Extrae el primer objeto JSON válido del texto (tolera fences ```json ... ```)."""
        text = content.strip()
        fence = re.search(r'```(?:json)?\s*(.*?)```', text, re.S)
        if fence:
            text = fence.group(1).strip()
        try:
            return json.loads(text)
        except json.JSONDecodeError:
            start, end = text.find('{'), text.rfind('}')
            if start != -1 and end > start:
                try:
                    return json.loads(text[start:end + 1])
                except json.JSONDecodeError:
                    pass
        raise OllamaError('Ollama devolvió JSON inválido')


class AIAgent:
    """Orquestador de IA: análisis post-escaneo, agente adaptativo y chat."""

    def __init__(self, base_url=None, model=None, lang='es', timeout=180, verbose=True):
        self.client = OllamaClient(base_url=base_url, model=model, timeout=timeout)
        self.lang = lang if lang in LANG else 'es'
        self.verbose = verbose
        self.available = False
        self.models = []
        self.engine = 'rule-based'
        self.model_name = None
        self.ad_data = load_ad_paths()
        self.ad_available = self.ad_data is not None
        if not self.ad_available and self.verbose:
            print(f"{Colors.WARNING}  [!] Aviso: data/ad_paths.json (heurística estilo "
                  f"mindmap AD OCD) no disponible; se usarán reglas locales.{Colors.ENDC}")
        self._check_connection()

    def _t(self, key):
        return LANG[self.lang].get(key, LANG['es'].get(key, key))

    def _check_connection(self):
        ok, models = self.client.ping()
        if ok:
            resolved = self.client.resolve_model(models)
            if resolved:
                self.available = True
                self.models = models
                self.model_name = resolved
                self.client.model = resolved
                self.engine = 'ollama'
                if self.verbose:
                    print(f"{Colors.GREEN}🤖{Colors.ENDC} Ollama conectado · modelo {Colors.BOLD}{resolved}{Colors.ENDC}")
            else:
                self.available = False
                self.models = models
                if self.verbose:
                    print(f"{Colors.WARNING}[!] Ollama activo pero sin modelos compatibles ({', '.join(models[:5]) or 'vacío'}).{Colors.ENDC}")
                    print(f"     Ejecuta: {Colors.OKBLUE}ollama pull llama3.1{Colors.ENDC}")
        elif self.verbose:
            print(f"{Colors.WARNING}[!] Ollama no disponible en {self.client.base_url}.{Colors.ENDC}")
            print(f"     Se usará {Colors.OKBLUE}{self._t('engine_rule')}{Colors.ENDC}.")
            print(f"     Instala Ollama (https://ollama.com) y ejecuta: {Colors.OKBLUE}ollama pull llama3.1{Colors.ENDC}")

    # ─────────────────────────────────────────────────────────
    # Contexto compacto para los prompts
    # ─────────────────────────────────────────────────────────
    @staticmethod
    def _finding_summary(f):
        return {
            'id': f.get('id'), 'name': f.get('name'),
            'severity': f.get('severity'), 'vulnerable': bool(f.get('vulnerable')),
            'skipped': bool(f.get('skipped')),
            'evidence': (f.get('evidence') or '')[:300],
        }

    def build_context(self, results, tool_catalog=None):
        ctx = {
            'target': results.get('target'),
            'stats': results.get('stats', {}),
            'elapsed': results.get('scan_elapsed', ''),
            'findings': [self._finding_summary(f) for f in results.get('findings', [])],
        }
        if tool_catalog:
            ctx['tool_catalog'] = [
                {'id': t['id'], 'name': t['name'], 'severity': t['severity'],
                 'time_estimate': t.get('time_estimate'), 'description': t.get('description')[:120]}
                for t in tool_catalog
            ]
        return json.dumps(ctx, ensure_ascii=False)

    # ─────────────────────────────────────────────────────────
    # Análisis post-escaneo
    # ─────────────────────────────────────────────────────────
    def analyze(self, results):
        start = time.time()
        if self.available:
            try:
                analysis = self._ollama_analyze(results)
            except OllamaError as e:
                if self.verbose:
                    print(f"{Colors.WARNING}[!] Error con Ollama ({e}); usando reglas locales.{Colors.ENDC}")
                analysis = self._rule_analyze(results)
                analysis['engine_error'] = str(e)
        else:
            analysis = self._rule_analyze(results)
        analysis['engine'] = self.engine
        analysis['model'] = self.model_name
        analysis['lang'] = self.lang
        analysis['duration'] = round(time.time() - start, 2)
        analysis['generated_at'] = time.strftime('%Y-%m-%d %H:%M:%S')
        # Rutas de decisión activadas según el mindmap AD (OCD): solo evidencia, nunca inventada.
        if self.ad_available:
            analysis['ad_paths'] = [
                {'id': p.get('id'), 'name': p.get('name'),
                 'source_branch': p.get('source_branch'),
                 'when': p.get('when'), 'then': p.get('then'),
                 'attck': p.get('attck', [])}
                for p in self._ad_matched(results.get('findings', []), results.get('target', ''))
            ]
        results['ai_analysis'] = analysis
        return analysis

    def _ollama_analyze(self, results):
        system = (
            "Eres SKADI-AI, un analista senior de seguridad ofensiva. Recibes el resultado JSON de un "
            "escaneo web. Devuelve SOLO JSON con esta estructura exacta:\n"
            '{"risk_score": <int 0-100>, "executive_summary": "<texto>", '
            '"false_positives": [{"finding": "<id>", "reason": "<texto>", "confidence": "high|medium|low"}], '
            '"remediation_plan": [{"priority": <int>, "action": "<texto>", "finding": "<id opcional>"}], '
            '"observations": ["<texto>", ...]}\n'
            "Sé riguroso: un hallazgo es falso positivo solo si la evidencia no lo sostiene. "
            "El plan de remediación debe ordenarse por prioridad (1 = más urgente)."
        )
        prompt = (
            f"Idioma de respuesta: {'español' if self.lang == 'es' else 'english'}.\n"
            f"Resultados del escaneo:\n{self.build_context(results)}\n"
            "Analiza y devuelve el JSON."
        )
        return self.client.chat([{'role': 'user', 'content': prompt}], system=system, json_mode=True)

    def _rule_analyze(self, results):
        vulns = [f for f in results.get('findings', []) if f.get('vulnerable')]
        skipped = [f for f in results.get('findings', []) if f.get('skipped')]
        total = results.get('stats', {}).get('total', 0)

        fps = self._rule_false_positives(results)
        fp_ids = {fp['finding'] for fp in fps}
        real = [v for v in vulns if v.get('id') not in fp_ids]

        # El riesgo y los conteos se calculan SOLO con hallazgos reales:
        # los falsos positivos no deben inflar la puntuación.
        counts = {'CRITICAL': 0, 'HIGH': 0, 'MEDIUM': 0, 'LOW': 0, 'INFO': 0}
        for v in real:
            sev = v.get('severity', 'INFO').upper()
            if sev in counts:
                counts[sev] += 1

        score = min(100, sum(SEVERITY_WEIGHT.get(s.upper(), 1) * c for s, c in counts.items()))
        level = ('CRITICAL' if score >= 70 else 'HIGH' if score >= 45
                 else 'MEDIUM' if score >= 25 else 'LOW' if score >= 10 else 'INFO')

        plan = self._rule_remediation_plan(real, fps, skipped)
        observations = self._rule_observations(results, skipped, fp_ids)

        if vulns:
            summary = self._t('summary_tpl').format(
                total=total, target=results.get('target'), elapsed=results.get('scan_elapsed', '?'),
                n=len(real), c=counts['CRITICAL'], h=counts['HIGH'], m=counts['MEDIUM'],
                score=score, level=self._t(f'risk_level_{level}'), fp=len(fps))
        else:
            summary = self._t('summary_ok').format(
                total=total, target=results.get('target'), elapsed=results.get('scan_elapsed', '?'),
                score=score, level=self._t(f'risk_level_{level}'))

        return {
            'risk_score': score,
            'risk_level': level,
            'executive_summary': summary,
            'false_positives': fps,
            'remediation_plan': plan,
            'observations': observations,
            'severity_counts': counts,
        }

    def _rule_false_positives(self, results):
        fps = []
        for f in results.get('findings', []):
            if not f.get('vulnerable'):
                continue
            fid = f.get('id')
            ev = (f.get('evidence') or '').lower()
            out = (f.get('raw_output') or '').lower()
            reason, conf = None, None

            if fid == 'waf_detection':
                if 'no waf' in ev or 'no waf' in out:
                    reason, conf = self._t('fp_waf_no'), 'high'
                elif self._waf_evidence_clean(f):
                    reason, conf = self._t('fp_waf_err'), 'high'
            elif fid == 'ssl_heartbleed':
                if 'not vulnerable' in ev or 'not vulnerable' in out:
                    reason, conf = self._t('fp_heartbleed_no'), 'high'
            elif fid == 'dns_zone_transfer':
                if ('failed' in ev or 'failed' in out or 'unable to' in out or 'error' in out
                        or ('records found' not in out and 'successful' not in out)):
                    reason, conf = self._t('fp_axfr_failed'), 'high'
            elif fid == 'subdomain_bruteforce':
                if ('usage' in ev or 'usage' in out or 'invalid value' in out
                        or 'unknown flag' in out or 'no such option' in out):
                    reason, conf = self._t('fp_usage_error'), 'high'
            elif fid in ('sql_injection', 'bsqli'):
                if any(p in ev or p in out for p in ('do not appear to be injectable',
                                                     'not injectable', 'not vulnerable',
                                                     'no parameter')):
                    reason, conf = self._t('fp_sql_not'), 'high'
            elif fid == 'nikto_scan':
                if 'no vulnerabilities' in ev or 'no vulnerabilities' in out:
                    reason, conf = self._t('fp_nikto_no'), 'high'
            elif fid == 'dir_bruteforce':
                if 'status:' not in ev:
                    reason, conf = self._t('fp_dir_no_status'), 'high'
            elif fid == 'lfi_rfi_check':
                if 'root:' not in ev:
                    reason, conf = self._t('fp_lfi_no_root'), 'high'
            elif fid in ('cms_detection', 'load_balancer_detection'):
                reason, conf = self._t('fp_info_by_design'), 'medium'
            elif fid in ('ssl_poodle', 'ssl_ccs_injection', 'ssl_logjam', 'ssl_freak',
                         'rce_check', 'slowloris_check'):
                if 'not vulnerable' in ev or 'not vulnerable' in out:
                    reason, conf = self._t('fp_not_vulnerable'), 'high'
            elif fid == 'nmap_ports':
                if '0 hosts up' in out or (ev and 'open' not in ev):
                    reason, conf = self._t('fp_weak_evidence'), 'medium'

            if reason is None and (not (f.get('evidence') or '').strip()
                                   or len((f.get('evidence') or '').strip()) < 25):
                reason, conf = self._t('fp_weak_evidence'), 'low'

            if reason:
                fps.append({
                    'finding': fid,
                    'name': f.get('name'),
                    'severity': f.get('severity'),
                    'reason': reason,
                    'confidence': conf,
                })
        return fps

    def _rule_remediation_plan(self, real, fps, skipped):
        plan = []
        order = {'CRITICAL': 0, 'HIGH': 1, 'MEDIUM': 2, 'LOW': 3, 'INFO': 4}
        real_sorted = sorted(real, key=lambda v: order.get(v.get('severity', 'INFO').upper(), 9))
        priority = 1
        for v in real_sorted:
            action = v.get('remediation') or ''
            if action:
                plan.append({
                    'priority': priority, 'finding': v.get('id'),
                    'severity': v.get('severity', 'INFO').upper(),
                    'action': f"[{v.get('name')}] {action}",
                })
                priority += 1
        if any(v.get('severity') in ('CRITICAL', 'HIGH') for v in real_sorted):
            plan.append({'priority': priority, 'finding': None, 'severity': 'HIGH',
                         'action': self._t('remediation_logs')})
            priority += 1
        if len(skipped) > 0:
            plan.append({'priority': priority, 'finding': None, 'severity': 'LOW',
                         'action': self._t('remediation_general')})
        if not plan:
            plan.append({'priority': 1, 'finding': None, 'severity': 'LOW',
                         'action': self._t('remediation_headers')})
        return plan

    def _rule_observations(self, results, skipped, fp_ids=None):
        obs = []
        if skipped:
            obs.append(self._t('obs_skipped').format(n=len(skipped)))
        fp_ids = fp_ids or set()
        if 'waf_detection' not in fp_ids and any(f.get('id') == 'waf_detection' and f.get('vulnerable')
                                                  for f in results.get('findings', [])):
            obs.append(self._t('obs_waf'))
        if any(f.get('id') == 'server_banner' and f.get('vulnerable') for f in results.get('findings', [])):
            obs.append(self._t('obs_banner'))
        if any(f.get('id') == 'nmap_ports' and '443' in (f.get('evidence') or '') for f in results.get('findings', [])):
            obs.append(self._t('obs_ssl'))
        target = results.get('target', '')
        if self._is_domain(target):
            obs.append(self._t('obs_domain'))
        # Observaciones de la heurística estilo mindmap AD (OCD), si está disponible.
        if self.ad_available:
            for o in observations_for(self._ad_matched(results.get('findings', []), target), self.lang):
                if o and o not in obs:
                    obs.append(o)
        return obs

    @staticmethod
    def _waf_evidence_clean(f):
        """True si la evidencia de waf_detection indica que NO hay WAF o que la prueba falló."""
        ev = (f.get('evidence') or '').lower()
        out = (f.get('raw_output') or '').lower()
        if 'no waf' in ev or 'no waf' in out:
            return True
        markers = ('error:wafw00f', 'something went wrong', 'max retries exceeded',
                   'wrong version number', 'traceback', 'connectionerror', 'ssl:')
        return any(k in ev or k in out for k in markers)

    @staticmethod
    def _is_domain(target):
        """Devuelve True si target es un nombre de dominio (no IP ni IP:puerto)."""
        if not target:
            return False
        host = target.split(':')[0].strip()
        if host.startswith(('http://', 'https://')):
            host = host.split('//', 1)[1]
        if not host or '.' not in host:
            return False
        return not host.replace('.', '').isdigit()

    # ─────────────────────────────────────────────────────────
    # Heurística estilo mindmap AD (Orange Cyberdefense)
    # ─────────────────────────────────────────────────────────
    def _ad_matched(self, findings_so_far, target):
        """Rutas de decisión activadas según la evidencia actual."""
        if not self.ad_available:
            return []
        return evaluate_paths(self.ad_data.get('paths', []), findings_so_far, target)

    def _ad_plan(self, findings_so_far, already_run, target=None):
        """Plan accionable derivado de las rutas AD activadas."""
        matched = self._ad_matched(findings_so_far, target)
        return build_plan(matched, already_run, self.lang)

    def _ad_ai_context(self, findings_so_far, target=None):
        """Contexto de rutas activadas para inyectar en los prompts de Ollama."""
        matched = self._ad_matched(findings_so_far, target)
        return build_ai_context(matched, self.lang)

    # ─────────────────────────────────────────────────────────
    # Modo agente adaptativo
    # ─────────────────────────────────────────────────────────
    def adaptive_stage1(self, tool_catalog, all_tools, target=None):
        """Decide el primer lote de herramientas (reconocimiento inicial)."""
        if self.available:
            try:
                return self._ollama_stage1(tool_catalog, all_tools, target)
            except OllamaError as e:
                if self.verbose:
                    print(f"{Colors.WARNING}[!] Error con Ollama ({e}); usando plan adaptativo local.{Colors.ENDC}")
        return self._rule_stage1(tool_catalog, all_tools, target)

    def adaptive_next(self, tool_catalog, findings_so_far, already_run, target=None):
        """Decide el siguiente lote de herramientas según el reconocimiento previo."""
        if self.available:
            try:
                return self._ollama_next(tool_catalog, findings_so_far, already_run, target)
            except OllamaError as e:
                if self.verbose:
                    print(f"{Colors.WARNING}[!] Error con Ollama ({e}); usando plan adaptativo local.{Colors.ENDC}")
        return self._rule_next(tool_catalog, findings_so_far, already_run, target)

    def _ollama_stage1(self, tool_catalog, all_tools, target=None):
        system = (
            "Eres SKADI-AI, un agente de pentesting autónomo estilo Redamon. Recibes un catálogo de "
            "herramientas. Decide qué herramientas lanzar primero (reconocimiento inicial): prefiere "
            "las rápidas e informativas (time_estimate short/medium) para mapear el objetivo antes de "
            "ataques pesados. Devuelve SOLO JSON: "
            '{"tools": ["<id>", ...], "reasoning": "<texto>"}'
        )
        prompt = (
            f"Idioma: {'español' if self.lang == 'es' else 'english'}. "
            f"Objetivo: {target or 'desconocido'} "
            f"Catálogo completo de herramientas: {json.dumps(all_tools, ensure_ascii=False)} "
            "Rutas de ataque activadas según la metodología del mindmap AD de Orange Cyberdefense "
            "(si las hay):\n"
            f"{self._ad_ai_context([], target)}\n"
            "Elige el primer lote y justifica brevemente."
        )
        data = self.client.chat([{'role': 'user', 'content': prompt}], system=system, json_mode=True)
        return self._sanitize_plan(data, tool_catalog)

    def _ollama_next(self, tool_catalog, findings_so_far, already_run, target=None):
        system = (
            "Eres SKADI-AI, un agente de pentesting autónomo estilo Redamon. Recibes los resultados "
            "del reconocimiento previo y el catálogo de herramientas. Decide qué herramientas lanzar "
            "ahora para maximizar el hallazgo de vulnerabilidades reales según la evidencia (p. ej. "
            "si hay WAF, tenlo en cuenta; si hay puertos abiertos, escanea servicios; si hay CMS, "
            "profundiza). NO repitas herramientas ya ejecutadas. Devuelve SOLO JSON: "
            '{"tools": ["<id>", ...], "reasoning": "<texto>", "skip": ["<id>", ...], "skip_reason": "<texto>"}'
        )
        prompt = (
            f"Idioma: {'español' if self.lang == 'es' else 'english'}. "
            f"Objetivo: {target or 'desconocido'} "
            f"Resultados del reconocimiento: {json.dumps(findings_so_far, ensure_ascii=False)} "
            f"Herramientas ya ejecutadas: {already_run} "
            f"Catálogo disponible: {json.dumps(tool_catalog, ensure_ascii=False)} "
            "Rutas de ataque activadas según la metodología del mindmap AD de Orange Cyberdefense "
            "(evalúalas y respétalas salvo que la evidencia las contradiga):\n"
            f"{self._ad_ai_context(findings_so_far, target)}\n"
            "Decide el siguiente lote."
        )
        data = self.client.chat([{'role': 'user', 'content': prompt}], system=system, json_mode=True)
        return self._sanitize_plan(data, tool_catalog)

    @staticmethod
    def _sanitize_plan(data, tool_catalog):
        valid = {t['id'] for t in tool_catalog}
        tools = [t for t in data.get('tools', []) if t in valid]
        skip = [t for t in data.get('skip', []) if t in valid]
        if not tools:
            raise OllamaError('El plan de la IA no contiene herramientas válidas')
        return {
            'tools': tools,
            'reasoning': str(data.get('reasoning', ''))[:500],
            'skip': skip,
            'skip_reason': str(data.get('skip_reason', ''))[:300],
        }

    def _rule_stage1(self, tool_catalog, all_tools, target=None):
        priority = ['waf_detection', 'cms_detection', 'nmap_ports', 'server_banner',
                    'http_methods', 'clickjacking', 'hsts', 'cors', 'cookie_secure']
        valid = {x['id'] for x in tool_catalog}
        chosen = [t for t in priority if t in valid]
        reasoning = ['Reconocimiento inicial: tecnologías, WAF, puertos y cabeceras de seguridad '
                     '(rápido y de bajo impacto).']
        # Rutas AD activables ya en la etapa 1 (p. ej. enumeración de dominio).
        ad = self._ad_plan([], [], target)
        for t in ad['run']:
            if t in valid and t not in chosen:
                chosen.append(t)
        reasoning.extend(ad['reasoning'])
        return {
            'tools': chosen,
            'reasoning': ' '.join(reasoning),
            'skip': [],
            'skip_reason': '',
        }

    def _rule_next(self, tool_catalog, findings_so_far, already_run, target=None):
        by_id = {f.get('id'): f for f in findings_so_far}
        catalog_ids = {t['id'] for t in tool_catalog}
        remaining = catalog_ids - set(already_run)
        chosen, reasoning, skip = [], [], []

        # 1) Rutas de decisión del mindmap AD (OCD): la evidencia manda.
        ad = self._ad_plan(findings_so_far, already_run, target)
        for t in ad['run']:
            if t in remaining and t not in chosen:
                chosen.append(t)
        for t in ad['skip']:
            if t not in skip:
                skip.append(t)
        reasoning.extend(ad['reasoning'])

        # 2) Reglas locales de respaldo (cubren lo que el JSON no expresa).
        ports = (by_id.get('nmap_ports', {}).get('evidence') or '').lower()
        has_443 = '443' in ports
        any_open = 'open' in ports and '0 hosts' not in (by_id.get('nmap_ports', {}).get('raw_output') or '').lower()

        if has_443:
            ssl_checks = ['ssl_heartbleed', 'ssl_freak', 'ssl_poodle', 'ssl_ccs_injection',
                          'ssl_logjam', 'ssl_ocsp_stapling']
            pending_ssl = [c for c in ssl_checks if c in remaining and c not in chosen]
            if pending_ssl:
                chosen.extend(pending_ssl)
                reasoning.append('Puerto 443 abierto → batería SSL (Heartbleed, FREAK, POODLE, '
                                 'CCS Injection, LOGJAM, OCSP Stapling)')
        if any_open and 'nikto_scan' in remaining and 'nikto_scan' not in chosen:
            chosen.append('nikto_scan')
            reasoning.append('Servicios expuestos → escaneo de servidor web (Nikto)')
        if 'dir_bruteforce' in remaining and any_open and 'dir_bruteforce' not in chosen:
            chosen.append('dir_bruteforce')
            reasoning.append('Servicio web activo → enumeración de directorios')
        if self._is_domain(target) and ('subdomain_bruteforce' in remaining or 'dns_zone_transfer' in remaining):
            if 'subdomain_bruteforce' in remaining and 'subdomain_bruteforce' not in chosen:
                chosen.append('subdomain_bruteforce')
                reasoning.append('Objetivo con dominio → enumerar subdominios')
            if 'dns_zone_transfer' in remaining and 'dns_zone_transfer' not in chosen:
                chosen.append('dns_zone_transfer')
                reasoning.append('Intentar transferencia de zona DNS')

        waf_found = bool(by_id.get('waf_detection', {}).get('vulnerable'))
        if waf_found and self._waf_evidence_clean(by_id.get('waf_detection', {})):
            waf_found = False
        if waf_found:
            for t in ('xss_check', 'sql_injection'):
                if t in remaining and t not in skip:
                    skip.append(t)
            skip_reason = 'WAF detectado: los payloads de inyección pueden bloquearse; verificar manualmente'
        else:
            if 'xss_check' in remaining and 'xss_check' not in chosen and 'xss_check' not in skip:
                chosen.append('xss_check')
                reasoning.append('Sin WAF → pruebas XSS viables')
            if 'sql_injection' in remaining and 'sql_injection' not in chosen and 'sql_injection' not in skip:
                chosen.append('sql_injection')
                reasoning.append('Sin WAF → pruebas SQLi viables')

        if ('lfi_rfi_check' in remaining and 'lfi_rfi_check' not in chosen
                and (by_id.get('cms_detection', {}).get('vulnerable')
                     or 'php' in (by_id.get('cms_detection', {}).get('evidence') or '').lower())):
            chosen.append('lfi_rfi_check')
            reasoning.append('PHP detectado → probar LFI/RFI')

        if not chosen:
            fallback = [t for t in ('xss_check', 'sql_injection', 'dir_bruteforce', 'nikto_scan',
                                    'ssl_heartbleed', 'dns_zone_transfer')
                        if t in remaining and t not in skip]
            chosen = fallback[:3]
            reasoning.append('Sin señales claras → lote de verificación estándar')

        return {
            'tools': chosen,
            'reasoning': ' '.join(reasoning) or 'Ninguna herramienta adicional requerida',
            'skip': skip,
            'skip_reason': skip_reason if waf_found else '',
        }

    # ─────────────────────────────────────────────────────────
    # Chat interactivo (--ask)
    # ─────────────────────────────────────────────────────────
    def answer_question(self, question, results):
        if self.available:
            try:
                return self._ollama_answer(question, results)
            except OllamaError as e:
                if self.verbose:
                    print(f"{Colors.WARNING}[!] Error con Ollama ({e}); usando respuestas locales.{Colors.ENDC}")
        return self._rule_answer(question, results)

    def _ollama_answer(self, question, results):
        system = (
            "Eres SKADI-AI, un analista de seguridad que responde preguntas sobre un escaneo web "
            "reciente. Responde de forma clara, técnica y concisa en el idioma de la pregunta."
        )
        prompt = (
            f"Resultados del escaneo (JSON):\n{self.build_context(results)}\n"
            f"Pregunta del usuario: {question}"
        )
        return self.client.chat([{'role': 'user', 'content': prompt}], system=system, json_mode=False, temperature=0.4)

    def _rule_answer(self, question, results):
        q = question.lower().strip()
        analysis = results.get('ai_analysis') or self._rule_analyze(results)
        vulns = [f for f in results.get('findings', []) if f.get('vulnerable')]
        t = self._t

        if q in (t('ask_resumen'), 'resumen', 'summary'):
            return analysis.get('executive_summary', '')
        if q in (t('ask_riesgo'), 'riesgo', 'risk', 'score'):
            return (f"Riesgo global: {analysis['risk_score']}/100 "
                    f"({t('risk_level_' + analysis['risk_level'])}).")
        if q in (t('ask_fp'), 'falsos positivos', 'false positives', 'fp'):
            fps = analysis.get('false_positives', [])
            if not fps:
                return "No se marcaron falsos positivos."
            lines = [f"- {fp['name']} ({fp['confidence']}): {fp['reason']}" for fp in fps]
            return "Posibles falsos positivos:\n" + '\n'.join(lines)
        if q in (t('ask_rem'), 'remediación', 'remediation', 'remediacion'):
            plan = analysis.get('remediation_plan', [])
            lines = [f"{p['priority']}. {p['action']}" for p in plan]
            return "Plan de remediación:\n" + '\n'.join(lines)

        for v in vulns:
            name = (v.get('name') or '').lower()
            if q and (q in name or name in q):
                return (f"[{v.get('severity')}] {v.get('name')}\n"
                        f"Descripción: {v.get('description')}\n"
                        f"Evidencia: {(v.get('evidence') or 'N/A')[:400]}\n"
                        f"Remediación: {v.get('remediation')}")

        return (t('ask_hint') + f"\n\nEstado del escaneo: {results.get('stats', {}).get('vulns_found', 0)} "
                f"vulnerabilidades en {results.get('target')}.")
