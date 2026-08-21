# tests/test_heuristics.py
# Pruebas del motor de decisión basado en el mindmap AD (OCD).
import os

from modules.heuristics import (
    build_ai_context, build_plan, evaluate, is_domain, load_ad_paths,
    match_path, observations_for,
)

DATA_DIR = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), 'data')


def paths():
    return load_ad_paths(os.path.join(DATA_DIR, 'ad_paths.json'))['paths']


def finding(fid, vulnerable=True, ev=''):
    return {'id': fid, 'vulnerable': vulnerable, 'evidence': ev}


def test_is_domain():
    assert is_domain('example.com')
    assert is_domain('sub.example.com')
    assert not is_domain('127.0.0.1')
    assert not is_domain('127.0.0.1:8000')
    assert not is_domain('')
    assert not is_domain(None)


def test_dominio_activa_enumeracion():
    ps = paths()
    matched = evaluate(ps, [], 'example.com')
    assert any(p['id'] == 'p01_domain_enum' for p in matched)


def test_ip_solo_activa_servicios():
    ps = paths()
    matched = evaluate(ps, [finding('nmap_ports', True, '22/tcp open ssh')], '127.0.0.1:8000')
    ids = {p['id'] for p in matched}
    assert 'p01_domain_enum' not in ids
    assert 'p02_services_deep' in ids


def test_nmap_saltado_no_activa_servicios():
    ps = paths()
    matched = evaluate(ps, [finding('nmap_ports', False, '')], '127.0.0.1:8000')
    assert all(p['id'] != 'p02_services_deep' for p in matched)


def test_waf_detectado_activa_evasion_y_salta_inyeccion():
    ps = paths()
    waf = finding('waf_detection', True, 'The site http://x is behind a WAF')
    matched = evaluate(ps, [waf], 'example.com')
    ids = {p['id'] for p in matched}
    assert 'p04_waf_evasion' in ids
    assert 'p05_no_waf_injection' not in ids


def test_plan_incluye_run_y_skip():
    ps = paths()
    matched = evaluate(ps, [finding('nmap_ports', True, '22/tcp open ssh')], '127.0.0.1:8000')
    plan = build_plan(matched, already_run=['nmap_ports'])
    assert 'nikto_scan' in plan['run']
    assert 'dir_bruteforce' in plan['run']
    assert plan['reasoning']


def test_observaciones_y_contexto():
    ps = paths()
    matched = evaluate(ps, [finding('server_banner', True, 'banner')], '127.0.0.1:8000')
    assert observations_for(matched, 'es')
    assert build_ai_context(matched, 'es')
