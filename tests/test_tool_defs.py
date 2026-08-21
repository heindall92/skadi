# tests/test_tool_defs.py
# Invariantes de definición de herramientas: keywords, negativos y rutas AD.
import json
import os

from tools.tool_defs import TOOLS, CUSTOM_CHECKS

DATA_DIR = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), 'data')


def test_todas_las_herramientas_externas_tienen_negativos():
    for t in TOOLS:
        assert t.get('negative_keywords'), f"{t['id']} sin negative_keywords"
        assert isinstance(t['negative_keywords'], list)


def test_keywords_y_negativos_no_se_anulan():
    # Un negativo que sea substring de un positivo anularía la detección.
    for t in TOOLS:
        for pos in t['keywords']:
            for neg in t.get('negative_keywords', []):
                assert neg not in pos, f"{t['id']}: negativo '{neg}' anula keyword '{pos}'"


def test_ids_unicos():
    ids = [t['id'] for t in TOOLS] + [c['id'] for c in CUSTOM_CHECKS]
    assert len(ids) == len(set(ids)), 'IDs duplicados entre TOOLS y CUSTOM_CHECKS'


def test_campos_obligatorios():
    for t in TOOLS + CUSTOM_CHECKS:
        for campo in ('id', 'name', 'severity', 'description', 'remediation'):
            assert t.get(campo), f"{t.get('id')} sin campo '{campo}'"


def test_ad_paths_no_inventan_ids():
    data = json.load(open(os.path.join(DATA_DIR, 'ad_paths.json'), encoding='utf-8'))
    valid = {t['id'] for t in TOOLS} | {c['id'] for c in CUSTOM_CHECKS}
    paths = data['paths']
    assert len(paths) >= 1
    for p in paths:
        assert p.get('id') and p.get('name'), 'Ruta AD sin id/name'
        for accion in ('run', 'skip'):
            for ref in (p.get('then') or {}).get(accion, []):
                assert ref in valid, f"Ruta {p['id']} referencia check inexistente: {ref}"
