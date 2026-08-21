# tests/test_scanner.py
# Pruebas unitarias del parser de salida de herramientas externas (sin red).
import subprocess
from types import SimpleNamespace

from modules.scanner import Scanner

ARGS = SimpleNamespace(quiet=True, checks=None, threads=4, tool_timeout=300,
                       ollama_url=None, model=None, lang='es', skip_ping=True)


def make_scanner(target='127.0.0.1:8000'):
    return Scanner(target, ARGS)


def fake_run(stdout='', stderr=''):
    return SimpleNamespace(stdout=stdout, stderr=stderr, returncode=0)


def patch_tool_ok(monkeypatch):
    monkeypatch.setattr('modules.scanner.shutil.which', lambda name: f'/usr/bin/{name}')


def test_marcadores_universales_presentes():
    s = make_scanner()
    for m in ('usage:', 'incorrect usage', 'invalid value', 'url scheme not specified',
              'unknown flag', 'no such option', 'flag needs an argument'):
        assert m in s._UNIVERSAL_NEGATIVES


def test_normalize_target():
    s = make_scanner()
    assert s.target == '127.0.0.1:8000'
    assert s.host == '127.0.0.1'
    assert make_scanner('example.com').target == 'example.com'


def test_select_checks_filtra():
    s = make_scanner()
    s._select_checks('nmap_ports,sql_injection')
    assert [t['id'] for t in s.tools] == ['nmap_ports', 'sql_injection']
    assert s.custom == []


def test_herramienta_no_instalada_se_salta(monkeypatch):
    monkeypatch.setattr('modules.scanner.shutil.which', lambda name: None)
    s = make_scanner()
    res = s._run_external_tool(s.tools[0])
    assert res['skipped'] is True
    assert 'no instalada' in res['reason']
    assert res['vulnerable'] is False


def test_negativo_especifico_no_marca_vulnerable(monkeypatch):
    patch_tool_ok(monkeypatch)
    monkeypatch.setattr('modules.scanner.subprocess.run',
                        lambda *a, **k: fake_run(stderr='Incorrect Usage: invalid value "x" for flag -d'))
    s = make_scanner()
    sql = next(t for t in s.tools if t['id'] == 'subdomain_bruteforce')
    res = s._run_external_tool(sql)
    assert res['vulnerable'] is False
    assert 'Evidencia negativa' in res['reason']


def test_negativo_universal_prevalece_sobre_positivo(monkeypatch):
    patch_tool_ok(monkeypatch)
    # La salida contiene el keyword positivo "open" y ademas "usage:":
    # el marcador universal de CLI debe ganar.
    monkeypatch.setattr('modules.scanner.subprocess.run',
                        lambda *a, **k: fake_run(stdout='22/tcp open ssh\nUsage: nmap [options]'))
    s = make_scanner()
    nmap = next(t for t in s.tools if t['id'] == 'nmap_ports')
    res = s._run_external_tool(nmap)
    assert res['vulnerable'] is False
    assert 'Evidencia negativa' in res['reason']


def test_sqlmap_no_inyectable_no_marca(monkeypatch):
    patch_tool_ok(monkeypatch)
    out = 'all tested parameters do not appear to be injectable'
    monkeypatch.setattr('modules.scanner.subprocess.run', lambda *a, **k: fake_run(stdout=out))
    s = make_scanner()
    sql = next(t for t in s.tools if t['id'] == 'sql_injection')
    res = s._run_external_tool(sql)
    assert res['vulnerable'] is False
    assert 'do not appear to be injectable' in res['reason']


def test_keyword_positivo_marca_vulnerable(monkeypatch):
    patch_tool_ok(monkeypatch)
    monkeypatch.setattr('modules.scanner.subprocess.run',
                        lambda *a, **k: fake_run(stdout='22/tcp open ssh'))
    s = make_scanner()
    nmap = next(t for t in s.tools if t['id'] == 'nmap_ports')
    res = s._run_external_tool(nmap)
    assert res['vulnerable'] is True
    assert 'open' in res['evidence']


def test_timeout_marca_skipped(monkeypatch):
    patch_tool_ok(monkeypatch)

    def boom(*a, **k):
        raise subprocess.TimeoutExpired('nmap', 300)

    monkeypatch.setattr('modules.scanner.subprocess.run', boom)
    s = make_scanner()
    res = s._run_external_tool(s.tools[0])
    assert res['skipped'] is True
    assert 'Timeout' in res['reason']


def test_timeout_por_herramienta_override(monkeypatch):
    """El timeout de tool_def ('timeout') tiene prioridad sobre tool_timeout global."""
    patch_tool_ok(monkeypatch)
    seen = {}

    def spy(*a, **k):
        seen['timeout'] = k.get('timeout')
        return fake_run(stdout='ok')

    monkeypatch.setattr('modules.scanner.subprocess.run', spy)
    s = make_scanner()
    slow = next(t for t in s.tools if t['id'] == 'slowloris_check')
    assert slow.get('timeout') == 360
    s._run_external_tool(slow)
    assert seen['timeout'] == 360

    # Sin 'timeout' en tool_def se usa el global (300)
    seen.clear()
    s._run_external_tool(s.tools[0])
    assert seen['timeout'] == 300


def get_tool(s, tid):
    return next(t for t in s.tools if t['id'] == tid)


def test_ssl_poodle_vulnerable_marca(monkeypatch):
    patch_tool_ok(monkeypatch)
    out = ('PORT   STATE SERVICE\n443/tcp open  https\n'
           '| ssl-poodle: \n'
           '|   VULNERABLE:\n'
           '|     SSLv3 supported and vulnerable to POODLE')
    monkeypatch.setattr('modules.scanner.subprocess.run', lambda *a, **k: fake_run(stdout=out))
    s = make_scanner()
    res = s._run_external_tool(get_tool(s, 'ssl_poodle'))
    assert res['vulnerable'] is True
    assert 'VULNERABLE' in res['evidence']


def test_ssl_poodle_not_vulnerable_no_marca(monkeypatch):
    patch_tool_ok(monkeypatch)
    out = '|_ssl-poodle: NOT VULNERABLE TO SSL POODLE'
    monkeypatch.setattr('modules.scanner.subprocess.run', lambda *a, **k: fake_run(stdout=out))
    s = make_scanner()
    res = s._run_external_tool(get_tool(s, 'ssl_poodle'))
    assert res['vulnerable'] is False
    assert 'not vulnerable' in res['reason']


def test_ssl_freak_cipher_export_marca(monkeypatch):
    patch_tool_ok(monkeypatch)
    out = ('Accepted  SSLv3  128 bits  ECDHE-RSA-AES128-SHA  Curve 25519 DHE 253\n'
           'Accepted  SSLv3  40 bits   EXP-RC4-MD5  RSA')
    monkeypatch.setattr('modules.scanner.subprocess.run', lambda *a, **k: fake_run(stdout=out))
    s = make_scanner()
    res = s._run_external_tool(get_tool(s, 'ssl_freak'))
    assert res['vulnerable'] is True
    assert 'EXP-' in res['evidence']


def test_ssl_freak_sin_cifrados_export_no_marca(monkeypatch):
    patch_tool_ok(monkeypatch)
    out = ('Accepted  TLSv1.3  256 bits  TLS_AES_256_GCM_SHA384\n'
           'Accepted  TLSv1.2  256 bits  ECDHE-RSA-AES256-GCM-SHA384  Curve 25519 DHE 253')
    monkeypatch.setattr('modules.scanner.subprocess.run', lambda *a, **k: fake_run(stdout=out))
    s = make_scanner()
    res = s._run_external_tool(get_tool(s, 'ssl_freak'))
    assert res['vulnerable'] is False


def test_bsqli_no_inyectable_no_marca(monkeypatch):
    patch_tool_ok(monkeypatch)
    out = ('[INFO] testing connection to the target URL\n'
           'all tested parameters do not appear to be injectable')
    monkeypatch.setattr('modules.scanner.subprocess.run', lambda *a, **k: fake_run(stdout=out))
    s = make_scanner()
    res = s._run_external_tool(get_tool(s, 'bsqli'))
    assert res['vulnerable'] is False
    assert 'do not appear to be injectable' in res['reason']


def test_lbd_sin_balanceador_no_marca(monkeypatch):
    patch_tool_ok(monkeypatch)
    out = ('Checking for DNS-Loadbalancing: NOT FOUND\n'
           'Checking for HTTP-Loadbalancing [Server]: NOT FOUND\n'
           '127.0.0.1 does NOT use Load-balancing.')
    monkeypatch.setattr('modules.scanner.subprocess.run', lambda *a, **k: fake_run(stdout=out))
    s = make_scanner()
    res = s._run_external_tool(get_tool(s, 'load_balancer_detection'))
    assert res['vulnerable'] is False


def test_lbd_con_balanceador_marca(monkeypatch):
    patch_tool_ok(monkeypatch)
    out = ('Checking for DNS-Loadbalancing: NOT FOUND\n'
           'Checking for HTTP-Loadbalancing [Server]: FOUND\n'
           '127.0.0.1 does Load-balancing. Found via Methods: HTTP[Server]')
    monkeypatch.setattr('modules.scanner.subprocess.run', lambda *a, **k: fake_run(stdout=out))
    s = make_scanner()
    res = s._run_external_tool(get_tool(s, 'load_balancer_detection'))
    assert res['vulnerable'] is True
    assert 'Found via Methods' in res['evidence']


def test_ocsp_stapling_ausente_marca(monkeypatch):
    patch_tool_ok(monkeypatch)

    def fake_ocsp(*a, **k):
        return SimpleNamespace(stdout='OCSP Response Status: no response sent\n'
                                     'TLS session ticket lifetime hint: 300 (seconds)',
                               stderr='', returncode=0)

    monkeypatch.setattr('modules.scanner.subprocess.run', fake_ocsp)
    s = make_scanner()
    custom = next(c for c in s.custom if c['id'] == 'ssl_ocsp_stapling')
    res = s._run_custom_check(custom)
    assert res['vulnerable'] is True
    assert 'no envía respuesta OCSP' in res['evidence']


def test_ocsp_stapling_habilitado_no_marca(monkeypatch):
    patch_tool_ok(monkeypatch)

    def fake_ocsp(*a, **k):
        return SimpleNamespace(stdout='OCSP Response Status: successful (0x0)\n'
                                     'OCSP Response Data:\n  OCSP Response Status: successful',
                               stderr='', returncode=0)

    monkeypatch.setattr('modules.scanner.subprocess.run', fake_ocsp)
    s = make_scanner()
    custom = next(c for c in s.custom if c['id'] == 'ssl_ocsp_stapling')
    res = s._run_custom_check(custom)
    assert res['vulnerable'] is False


def test_ocsp_stapling_handshake_fallido_skip(monkeypatch):
    patch_tool_ok(monkeypatch)

    def fake_ocsp(*a, **k):
        return SimpleNamespace(stdout='connect: Connection refused', stderr='', returncode=1)

    monkeypatch.setattr('modules.scanner.subprocess.run', fake_ocsp)
    s = make_scanner()
    custom = next(c for c in s.custom if c['id'] == 'ssl_ocsp_stapling')
    res = s._run_custom_check(custom)
    assert res['skipped'] is True
