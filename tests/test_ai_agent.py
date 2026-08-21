# tests/test_ai_agent.py
# Pruebas del analizador rule-based: detección de falsos positivos y cálculo de riesgo.
from modules.ai_agent import AIAgent, LANG, SEVERITY_WEIGHT


def make_agent(lang='es'):
    return AIAgent(lang=lang, verbose=False)


def finding(fid, sev, evidencia, out=''):
    return {
        'id': fid, 'name': fid, 'severity': sev, 'vulnerable': True,
        'evidence': evidencia, 'raw_output': out,
        'description': 'd', 'remediation': 'r',
    }


def results_con(findings, total=17):
    return {
        'target': '127.0.0.1:8000', 'scan_elapsed': '6s',
        'stats': {'total': total, 'skipped': 0, 'vulns_found': len(findings)},
        'findings': findings,
    }


def test_lang_tiene_fp_usage_error():
    for lang in ('es', 'en'):
        assert LANG[lang]['fp_usage_error']


def test_sqlmap_do_not_appear_es_fp():
    f = finding('sql_injection', 'CRITICAL',
                'all tested parameters do not appear to be injectable')
    fps = make_agent()._rule_false_positives(results_con([f]))
    assert any(fp['finding'] == 'sql_injection' for fp in fps)


def test_sqlmap_injection_real_no_es_fp():
    f = finding('sql_injection', 'CRITICAL',
                'identified the following injection point: http://127.0.0.1:8000/?id=1',
                out='Parameter: id (GET)\nType: boolean-based blind')
    fps = make_agent()._rule_false_positives(results_con([f]))
    assert fps == []


def test_subdomain_usage_error_es_fp():
    f = finding('subdomain_bruteforce', 'MEDIUM', 'gobuster dns - Uses DNS subdomain enumeration mode',
                out='Incorrect Usage: invalid value "127.0.0.1:8000" for flag -d')
    fps = make_agent()._rule_false_positives(results_con([f]))
    assert any(fp['finding'] == 'subdomain_bruteforce' for fp in fps)


def test_dns_zone_transfer_sin_registros_es_fp():
    f = finding('dns_zone_transfer', 'HIGH',
                'Checking for Zone Transfer for 127.0.0.1:8000 name servers',
                out='[*] Checking for Zone Transfer for 127.0.0.1:8000 name servers\n[!] error')
    fps = make_agent()._rule_false_positives(results_con([f]))
    assert any(fp['finding'] == 'dns_zone_transfer' for fp in fps)


def test_dns_zone_transfer_real_no_es_fp():
    f = finding('dns_zone_transfer', 'HIGH',
                'Zone Transfer successful: 5 records found',
                out='[*] Zone Transfer successful\nrecords found: 5')
    fps = make_agent()._rule_false_positives(results_con([f]))
    assert fps == []


def test_dir_bruteforce_sin_status_es_fp():
    f = finding('dir_bruteforce', 'MEDIUM', '2026/08/21 18:19:56 url scheme not specified')
    fps = make_agent()._rule_false_positives(results_con([f]))
    assert any(fp['finding'] == 'dir_bruteforce' for fp in fps)


def test_waf_error_es_fp():
    f = finding('waf_detection', 'INFO', 'ERROR:wafw00f:Something went wrong',
                out='Traceback (most recent call last)')
    fps = make_agent()._rule_false_positives(results_con([f]))
    assert any(fp['finding'] == 'waf_detection' for fp in fps)


def test_riesgo_excluye_falsos_positivos():
    # CRITICAL (sql) + HIGH (axfr) son FPs: el riesgo no debe incluirlos.
    f1 = finding('sql_injection', 'CRITICAL', 'do not appear to be injectable')
    f2 = finding('dns_zone_transfer', 'HIGH', 'Checking for Zone Transfer', out='error')
    f3 = finding('nmap_ports', 'MEDIUM',
                '22/tcp   open  ssh     OpenSSH 10.3p1 Debian 5 (protocol 2.0)\n'
                '8000/tcp open  http    SimpleHTTPServer 0.6 (Python 3.14.6)')
    an = make_agent()._rule_analyze(results_con([f1, f2, f3]))
    assert an['severity_counts'] == {'CRITICAL': 0, 'HIGH': 0, 'MEDIUM': 1, 'LOW': 0, 'INFO': 0}
    assert an['risk_score'] == SEVERITY_WEIGHT['MEDIUM']
    assert len(an['false_positives']) == 2
    plan_ids = [p.get('finding') for p in an['remediation_plan']]
    assert 'nmap_ports' in plan_ids
    assert 'sql_injection' not in plan_ids


def test_riesgo_critico_real_se_mantiene():
    f = finding('sql_injection', 'CRITICAL',
                'identified the following injection point: http://127.0.0.1:8000/?id=1',
                out='Parameter: id (GET)\nType: boolean-based blind')
    an = make_agent()._rule_analyze(results_con([f]))
    assert an['severity_counts']['CRITICAL'] == 1
    assert an['risk_score'] == SEVERITY_WEIGHT['CRITICAL']
    assert an['false_positives'] == []


def test_lang_tiene_fp_not_vulnerable():
    for lang in ('es', 'en'):
        assert LANG[lang]['fp_not_vulnerable']


def test_bsqli_no_inyectable_es_fp():
    f = finding('bsqli', 'HIGH', 'all tested parameters do not appear to be injectable')
    fps = make_agent()._rule_false_positives(results_con([f]))
    assert any(fp['finding'] == 'bsqli' for fp in fps)


def test_bsqli_real_no_es_fp():
    f = finding('bsqli', 'HIGH',
                'identified the following injection point: http://127.0.0.1:8000/?id=1',
                out='Parameter: id (GET)\nType: boolean-based blind')
    fps = make_agent()._rule_false_positives(results_con([f]))
    assert fps == []


def test_ssl_poodle_not_vulnerable_es_fp():
    f = finding('ssl_poodle', 'HIGH', '|_ssl-poodle: NOT VULNERABLE TO SSL POODLE',
                out='PORT STATE SERVICE\n443/tcp open https')
    fps = make_agent()._rule_false_positives(results_con([f]))
    assert any(fp['finding'] == 'ssl_poodle' for fp in fps)


def test_ssl_poodle_vulnerable_no_es_fp():
    f = finding('ssl_poodle', 'HIGH', '| ssl-poodle: VULNERABLE - SSLv3 supported',
                out='PORT STATE SERVICE\n443/tcp open https')
    fps = make_agent()._rule_false_positives(results_con([f]))
    assert fps == []


def test_load_balancer_info_por_diseno():
    f = finding('load_balancer_detection', 'INFO', '127.0.0.1 does Load-balancing. Found via Methods: DNS')
    fps = make_agent()._rule_false_positives(results_con([f]))
    assert any(fp['finding'] == 'load_balancer_detection' for fp in fps)


def test_rule_next_has_443_lanza_bateria_ssl():
    agent = make_agent()
    catalog = [
        {'id': 'ssl_heartbleed', 'name': 'h', 'severity': 'CRITICAL'},
        {'id': 'ssl_freak', 'name': 'f', 'severity': 'MEDIUM'},
        {'id': 'ssl_poodle', 'name': 'p', 'severity': 'HIGH'},
        {'id': 'ssl_ccs_injection', 'name': 'c', 'severity': 'HIGH'},
        {'id': 'ssl_logjam', 'name': 'l', 'severity': 'MEDIUM'},
        {'id': 'ssl_ocsp_stapling', 'name': 'o', 'severity': 'LOW'},
    ]
    findings = [{
        'id': 'nmap_ports', 'name': 'nmap', 'severity': 'MEDIUM', 'vulnerable': True,
        'evidence': '443/tcp open https', 'raw_output': 'Nmap done: 1 IP address (1 host up)',
    }]
    plan = agent._rule_next(catalog, findings, already_run=['nmap_ports'], target='127.0.0.1')
    assert 'ssl_heartbleed' in plan['tools']
    assert 'ssl_poodle' in plan['tools']
    assert 'ssl_ocsp_stapling' in plan['tools']
