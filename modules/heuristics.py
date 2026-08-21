# modules/heuristics.py
# Motor de decisión guiado por evidencia para SKADI.
#
# Adapta la metodología del mindmap de ataque a Active Directory de
# Orange Cyberdefense (OCD): un árbol de decisión en el que "si se observa X
# -> se prueba Y" y "si Y no aplica -> se omite o se registra una observación".
#
# Las rutas de decisión viven en data/ad_paths.json (configurables vía
# SKADI_AD_PATHS o el parámetro path de load_ad_paths). Este módulo solo las
# carga, evalúa contra los hallazgos del escaneo y produce un plan accionable:
#   - run:       herramientas/checks recomendados para el siguiente lote
#   - skip:      herramientas/checks que se deben omitir (y por qué)
#   - observe:   observaciones para el análisis y el reporte
#   - reasoning: justificación legible (ES/EN) para consola y prompts de IA
#
# Si el archivo de rutas no está disponible, el motor lo indica y los
# llamadores deben continuar con sus reglas de respaldo (degradación elegante).
import json
import os

DEFAULT_PATH_FILE = os.path.join(
    os.path.dirname(os.path.dirname(os.path.abspath(__file__))), 'data', 'ad_paths.json'
)


def _candidate_paths():
    """Rutas candidatas para ad_paths.json: repo (desarrollo) y paquete instalado."""
    candidates = [DEFAULT_PATH_FILE]
    try:
        from importlib.resources import files as _files
        candidates.append(os.fspath(_files('data').joinpath('ad_paths.json')))
    except Exception:
        pass
    return candidates

_MISSING_WARNING = (
    "[!] Aviso: data/ad_paths.json (heurística estilo mindmap AD OCD) no está "
    "disponible; se usarán las reglas locales de respaldo."
)


class HeuristicError(Exception):
    """Error de carga/evaluación de las rutas de decisión."""
    pass


def is_domain(target):
    """Devuelve True si target es un nombre de dominio (no IP ni IP:puerto)."""
    if not target:
        return False
    host = target.split(':')[0].strip()
    if host.startswith(('http://', 'https://')):
        host = host.split('//', 1)[1]
    if not host or '.' not in host:
        return False
    return not host.replace('.', '').isdigit()


def load_ad_paths(path=None):
    """Carga data/ad_paths.json. Devuelve el dict completo o None si falta/es inválido."""
    path = path or os.environ.get('SKADI_AD_PATHS')
    if path:
        if not os.path.isfile(path):
            return None
    else:
        path = next((p for p in _candidate_paths() if os.path.isfile(p)), None)
        if path is None:
            return None
    try:
        with open(path, 'r', encoding='utf-8') as f:
            data = json.load(f)
    except (OSError, json.JSONDecodeError):
        return None
    if not isinstance(data, dict) or not isinstance(data.get('paths'), list):
        return None
    return data


def _lang_text(value, lang):
    """Devuelve el texto en el idioma pedido de un dict {'es': ..., 'en': ...}."""
    if isinstance(value, str):
        return value
    if isinstance(value, dict):
        return value.get(lang) or value.get('es') or ''
    return str(value)


def _match_condition(cond, by_id, target):
    """Evalúa una condición individual contra los hallazgos y el objetivo.

    Operadores soportados (uno por condición):
      - target_is_domain: bool -> compara con el tipo de objetivo
      - finding: <id> con modificadores opcionales:
          vulnerable: bool          (requiere que el check haya corrido, no saltado)
          not_vulnerable: bool     (igual, requiere check corrido)
          skipped: bool
          evidence_contains: [str,...]      (subcadena en evidence, case-insensitive)
          not_evidence_contains: [str,...]
          raw_contains: [str,...]           (subcadena en raw_output)
          exists: bool (default True)
    """
    if 'target_is_domain' in cond:
        return is_domain(target) == bool(cond['target_is_domain'])

    if 'finding' in cond:
        f = by_id.get(cond['finding'])
        if f is None:
            return False
        if not cond.get('exists', True):
            return True
        skipped = bool(f.get('skipped'))
        # Sin evidencia (check saltado) no puede confirmar ni negar nada.
        if skipped and ('vulnerable' in cond or 'not_vulnerable' in cond
                        or 'evidence_contains' in cond or 'not_evidence_contains' in cond
                        or 'raw_contains' in cond):
            return False
        if 'skipped' in cond and skipped != bool(cond['skipped']):
            return False
        if 'vulnerable' in cond and bool(f.get('vulnerable')) != bool(cond['vulnerable']):
            return False
        if 'not_vulnerable' in cond and bool(f.get('vulnerable')) == bool(cond['not_vulnerable']):
            return False

        ev = (f.get('evidence') or '').lower()
        for kw in cond.get('evidence_contains', []):
            if str(kw).lower() not in ev:
                return False
        for kw in cond.get('not_evidence_contains', []):
            if str(kw).lower() in ev:
                return False
        raw = (f.get('raw_output') or '').lower()
        for kw in cond.get('raw_contains', []):
            if str(kw).lower() not in raw:
                return False
        return True

    return False


def match_path(path, by_id, target):
    """Devuelve True si la ruta se activa con la evidencia actual."""
    when = path.get('when') or {}
    if 'all' in when:
        for cond in when['all']:
            if not _match_condition(cond, by_id, target):
                return False
    if 'any' in when:
        matched_any = False
        for cond in when['any']:
            if _match_condition(cond, by_id, target):
                matched_any = True
                break
        if not matched_any:
            return False
    return True


def evaluate(paths, findings, target):
    """Evalúa todas las rutas contra los hallazgos. Devuelve las que se activan."""
    by_id = {f.get('id'): f for f in findings}
    matched = []
    for path in paths or []:
        if not isinstance(path, dict) or not path.get('id'):
            continue
        if match_path(path, by_id, target):
            matched.append(path)
    return matched


def build_plan(matched_paths, already_run, lang='es'):
    """Convierte las rutas activadas en un plan accionable (run/skip/observe/reasoning).

    - run: herramientas recomendadas que aún no se han ejecutado
    - skip: herramientas a omitir
    - observe: textos de observación (idioma según lang)
    - reasoning: justificación consolidada (idioma según lang)
    """
    run, skip, observe, reasoning = [], [], [], []
    for p in matched_paths:
        then = p.get('then') or {}
        for t in then.get('run', []):
            if t not in run and t not in (already_run or []):
                run.append(t)
        for t in then.get('skip', []):
            if t not in skip:
                skip.append(t)
        for o in then.get('observe', []):
            text = _lang_text(o, lang)
            if text and text not in observe:
                observe.append(text)
        r = _lang_text(then.get('reasoning'), lang)
        if r and r not in reasoning:
            reasoning.append(r)
    return {
        'run': run,
        'skip': skip,
        'observe': observe,
        'reasoning': reasoning,
    }


def build_ai_context(matched_paths, lang='es'):
    """Texto legible con las rutas activadas para inyectar en prompts de la IA."""
    if not matched_paths:
        return '(ninguna ruta de ataque activada por la evidencia actual)'
    lines = []
    for p in matched_paths:
        pid = p.get('id', '?')
        name = p.get('name', '')
        branch = p.get('source_branch', '')
        then = p.get('then') or {}
        detail = _lang_text(then.get('reasoning'), lang) or ''
        attck = ','.join(p.get('attck', []))
        lines.append(f"- {pid} [{name}] (rama fuente: {branch}; ATT&CK: {attck or 'N/A'}): {detail}")
    return '\n'.join(lines)


def observations_for(matched_paths, lang='es'):
    """Observaciones textuales de las rutas activadas (para análisis/reporte)."""
    obs = []
    for p in matched_paths:
        for o in (p.get('then') or {}).get('observe', []):
            text = _lang_text(o, lang)
            if text and text not in obs:
                obs.append(text)
    return obs
