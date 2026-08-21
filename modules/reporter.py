# modules/reporter.py
import os
import sys
import json
import math
import tempfile
from datetime import datetime
from modules import __version__ as VERSION


class Reporter:
    def __init__(self, results, args):
        self.results = results
        self.args = args
        self.output_dir = self._resolve_output_dir(args.output or 'output')
        self.target = results['target']
        self.timestamp = datetime.now().strftime('%Y-%m-%d %H:%M:%S')
        os.makedirs(self.output_dir, exist_ok=True)

    @staticmethod
    def _resolve_output_dir(path):
        """Devuelve `path` si es creable/escribible; si no, cae a un dir temporal."""
        try:
            os.makedirs(path, exist_ok=True)
            probe = os.path.join(path, '.skadi_write_probe')
            with open(probe, 'w') as f:
                f.write('')
            os.remove(probe)
            return path
        except OSError:
            fallback = tempfile.mkdtemp(prefix='skadi_')
            print(f"[!] Aviso: directorio de salida '{path}' no escribible; "
                  f"los reportes se guardarán en {fallback}", file=sys.stderr)
            return fallback

    # ─────────────────────────────────────────────────────────
    # Reporte de texto plano
    # ─────────────────────────────────────────────────────────
    def generate_summary_text(self):
        lines = ['=' * 70]
        lines.append(f'  SKADI - Scan Report')
        lines.append(f'  Target: {self.results["target"]}')
        lines.append(f'  Date: {self.results["timestamp"]}')
        lines.append('=' * 70)
        lines.append('')
        lines.append('  Statistics:')
        lines.append(f'    Total Checks: {self.results["stats"]["total"]}')
        lines.append(f'    Skipped:      {self.results["stats"]["skipped"]}')
        lines.append(f'  Vulnerabilities Found: {self.results["stats"]["vulns_found"]}')
        lines.append('')

        vulns = [f for f in self.results['findings'] if f.get('vulnerable')]
        if vulns:
            lines.append('  VULNERABILITIES FOUND:')
            lines.append('  ' + '-' * 60)
            for v in vulns:
                lines.append(f'  [{v["severity"]}] {v["name"]}')
                lines.append(f'    Description: {v["description"]}')
                if v.get('evidence'):
                    lines.append('    Evidence:')
                    for e in v['evidence'].split('\n')[:5]:
                        lines.append(f'      {e.strip()}')
                lines.append(f'    Remediation: {v["remediation"]}')
                lines.append('')

        ok_checks = [f for f in self.results['findings'] if not f.get('vulnerable') and not f.get('skipped')]
        if ok_checks:
            lines.append(f'  Clean Checks ({len(ok_checks)}):')
            for c in ok_checks:
                lines.append(f'    [OK] {c["name"]}')

        skipped = [f for f in self.results['findings'] if f.get('skipped')]
        if skipped:
            lines.append(f'\n  Skipped Checks ({len(skipped)}):')
            for s in skipped:
                lines.append(f'    [SKIP] {s["name"]}: {s.get("reason", "Unknown")}')

        ai = self.results.get('ai_analysis')
        if ai:
            lines.append('')
            lines.append('  AI ANALYSIS:')
            lines.append('  ' + '-' * 60)
            engine = ai.get('engine', 'rule-based')
            if engine == 'ollama':
                lines.append(f'  Engine: Ollama ({ai.get("model", "?")})')
            else:
                lines.append('  Engine: local rule-based analysis')
            lines.append(f'  Risk Score: {ai.get("risk_score", "?")}/100 ({ai.get("risk_level", "?")})')
            lines.append(f'  Executive Summary: {ai.get("executive_summary", "")}')
            fps = ai.get('false_positives', [])
            if fps:
                lines.append(f'  Possible False Positives ({len(fps)}):')
                for fp in fps:
                    name = fp.get('name') or fp.get('finding') or '?'
                    lines.append(f'    - [{fp.get("confidence", "?")}] {name}: {fp.get("reason", "")}')
            else:
                lines.append('  Possible False Positives: none')
            plan = ai.get('remediation_plan', [])
            if plan:
                lines.append('  Prioritized Remediation Plan:')
                for p in plan:
                    lines.append(f'    {p.get("priority")}. [{p.get("severity", "?")}] {p.get("action", "")}')
            obs = ai.get('observations', [])
            if obs:
                lines.append('  Observations:')
                for o in obs:
                    lines.append(f'    - {o}')
            ad_paths = ai.get('ad_paths', [])
            if ad_paths:
                lines.append(f'  AD Decision Paths (OCD mindmap, {len(ad_paths)} activated):')
                for p in ad_paths:
                    then = p.get('then') or {}
                    run = ', '.join(then.get('run', [])) or '(none)'
                    sk = ', '.join(then.get('skip', []))
                    line = f'    - {p.get("id", "?")}: {p.get("name", "")} -> run: {run}'
                    if sk:
                        line += f' | skip: {sk}'
                    lines.append(line)
            adaptive = ai.get('adaptive_plan')
            if adaptive:
                lines.append('  AI Adaptive Plan:')
                for st in adaptive:
                    tools = ', '.join(st.get('tools', [])) or '(none)'
                    lines.append(f'    Stage {st.get("stage")}: {tools}')
                    if st.get('reasoning'):
                        lines.append(f'      Reasoning: {st.get("reasoning")}')
                    if st.get('skip'):
                        lines.append(f'      Skipped: {st.get("skip_reason", "")}')

        lines.extend(['', '=' * 70, '  Scan completed.', '=' * 70])
        return '\n'.join(lines)

    # ─────────────────────────────────────────────────────────
    # Charts estilo Monocharts (SVG puro)
    # ─────────────────────────────────────────────────────────
    SEVERITY_ORDER = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO']
    SEVERITY_COLORS = {
        'CRITICAL': '#e03030', 'HIGH': '#e06800', 'MEDIUM': '#ccaa00',
        'LOW': '#3377dd', 'INFO': '#778899'
    }

    def _severity_counts(self, vulns):
        counts = {s: 0 for s in self.SEVERITY_ORDER}
        for v in vulns:
            sev = v['severity'].upper()
            if sev in counts:
                counts[sev] += 1
        return counts

    def _chart_donut(self, vulns):
        """Donut ring con extremos redondeados (stroke-dasharray + linecap round)."""
        counts = self._severity_counts(vulns)
        total = sum(counts.values()) or 1
        cx, cy, r = 120, 120, 82
        circ = 2 * math.pi * r
        offset = 0
        segments = ''
        for sev in self.SEVERITY_ORDER:
            val = counts[sev]
            if val == 0:
                continue
            seg_len = (val / total) * circ
            segments += (
                f'<circle cx="{cx}" cy="{cy}" r="{r}" fill="none" '
                f'stroke="{self.SEVERITY_COLORS[sev]}" stroke-width="34" '
                f'stroke-linecap="round" stroke-dasharray="{seg_len - 2} {circ - seg_len + 2}" '
                f'stroke-dashoffset="{-offset}" opacity="0.88"/>'
            )
            offset += seg_len
        if not segments:
            segments = (
                f'<circle cx="{cx}" cy="{cy}" r="{r}" fill="none" '
                f'stroke="oklch(1 0 0 / 0.08)" stroke-width="34"/>'
            )
        legend = ''.join(
            f'<span class="legend-item"><span class="legend-dot" style="background:{self.SEVERITY_COLORS[sev]}"></span>'
            f'{sev} ({counts[sev]})</span>'
            for sev in self.SEVERITY_ORDER if counts[sev] > 0
        )
        return f'''
        <div class="chart-container">
            <svg viewBox="0 0 240 240" width="220" height="220" style="display:block;margin:0 auto">
                <g transform="rotate(-90 120 120)">{segments}</g>
                <text x="120" y="116" text-anchor="middle" fill="var(--text-primary)" font-size="30" font-weight="700" font-family="Inter">{len(vulns)}</text>
                <text x="120" y="136" text-anchor="middle" fill="var(--text-muted)" font-size="11" font-family="Inter">vulns</text>
            </svg>
            <div class="chart-legend">{legend}</div>
        </div>'''

    def _chart_pill_pillars(self, vulns):
        """Barras horizontales tipo píldora (Monocharts Pill Pillars)."""
        counts = self._severity_counts(vulns)
        max_val = max(counts.values()) or 1
        bar_h, gap = 30, 12
        total_h = len(self.SEVERITY_ORDER) * (bar_h + gap) - gap
        w = 420
        bars = ''
        for i, sev in enumerate(self.SEVERITY_ORDER):
            val = counts[sev]
            bar_w = max(6, (val / max_val) * (w - 140))
            y = i * (bar_h + gap)
            bars += f'''
                <g class="pill-bar-group">
                    <text x="96" y="{y + bar_h / 2 + 4}" text-anchor="end" fill="var(--text-secondary)" font-size="10.5" font-family="Inter" font-weight="600">{sev}</text>
                    <rect x="104" y="{y}" width="{bar_w}" height="{bar_h}" rx="{bar_h / 2}" ry="{bar_h / 2}"
                          fill="{self.SEVERITY_COLORS[sev]}" opacity="0.85">
                        <title>{sev}: {val}</title>
                    </rect>
                    <text x="{110 + bar_w}" y="{y + bar_h / 2 + 4}" fill="var(--text-primary)" font-size="12" font-family="Inter" font-weight="700">{val}</text>
                </g>'''
        return f'<svg viewBox="0 0 {w} {total_h + 4}" width="100%" style="display:block">{bars}</svg>'

    def _chart_sparkline(self):
        """Sparkline de actividad (Monocharts Sparkline Telemetry)."""
        vulns = [f for f in self.results['findings'] if f.get('vulnerable')]
        counts = self._severity_counts(vulns)
        base = [counts['LOW'], counts['MEDIUM'], counts['HIGH'], counts['CRITICAL']]
        clean = self.results['stats']['total'] - sum(counts.values())
        series = [clean] + base
        w, h = 400, 70
        pad = 8
        max_v = max(series + [1]) or 1
        pts = []
        for i, v in enumerate(series):
            x = pad + (i * (w - 2 * pad) / (len(series) - 1)) if len(series) > 1 else w / 2
            y = h - pad - (v / max_v) * (h - 2 * pad)
            pts.append((round(x, 1), round(y, 1)))
        pts_str = ' '.join(f'{x},{y}' for x, y in pts)
        area = f'M {pts[0][0]} {h - pad} L ' + ' L '.join(f'{x},{y}' for x, y in pts) + f' L {pts[-1][0]} {h - pad} Z'
        labels = ['OK', 'LOW', 'MED', 'HIGH', 'CRIT']
        x_labels = ''.join(
            f'<text x="{pts[i][0]}" y="{h - 2}" text-anchor="middle" fill="var(--text-muted)" font-size="9" font-family="Inter">{labels[i]}</text>'
            for i in range(len(pts))
        )
        return f'''
        <svg viewBox="0 0 {w} {h}" width="100%" style="display:block">
            <defs>
                <linearGradient id="sparkGrad" x1="0" y1="0" x2="0" y2="1">
                    <stop offset="0%" stop-color="oklch(0.65 0.18 150)" stop-opacity="0.35"/>
                    <stop offset="100%" stop-color="oklch(0.65 0.18 150)" stop-opacity="0"/>
                </linearGradient>
            </defs>
            <path d="{area}" fill="url(#sparkGrad)"/>
            <polyline points="{pts_str}" fill="none" stroke="oklch(0.65 0.18 150)" stroke-width="2.5"
                      stroke-linecap="round" stroke-linejoin="round"/>
            <circle cx="{pts[-1][0]}" cy="{pts[-1][1]}" r="4" fill="oklch(0.65 0.18 150)" stroke="var(--bg-body)" stroke-width="2"/>
            {x_labels}
        </svg>'''

    # ─────────────────────────────────────────────────────────
    # Reporte HTML (Glass Aurelia + dark/light + ES/EN + Lucide + charts + PDF)
    # ─────────────────────────────────────────────────────────
    def generate_html(self):
        total = self.results['stats']['total']
        vulns_found = self.results['stats']['vulns_found']
        skipped = self.results['stats']['skipped']
        ok_count = total - vulns_found - skipped

        vulns = [f for f in self.results['findings'] if f.get('vulnerable')]
        ok_checks = [f for f in self.results['findings'] if not f.get('vulnerable') and not f.get('skipped')]
        skipped_checks = [f for f in self.results['findings'] if f.get('skipped')]

        if vulns_found == 0:
            hero_gradient = "135deg, oklch(0.45 0.12 160) 0%, oklch(0.22 0.04 165) 100%"
            hero_icon = "shield-check"
            hero_icon_color = "oklch(0.65 0.18 150)"
        else:
            hero_gradient = "135deg, oklch(0.55 0.15 30) 0%, oklch(0.25 0.06 250) 100%"
            hero_icon = "shield-alert"
            hero_icon_color = "oklch(0.65 0.22 30)"

        sev_colors = {
            'CRITICAL': ('oklch(0.58 0.22 30)', 'oklch(0.48 0.20 30 / 0.15)', '#e03030', 'circle-alert'),
            'HIGH': ('oklch(0.65 0.18 50)', 'oklch(0.55 0.15 50 / 0.12)', '#e06800', 'chevron-up'),
            'MEDIUM': ('oklch(0.70 0.16 85)', 'oklch(0.60 0.12 85 / 0.10)', '#ccaa00', 'minus'),
            'LOW': ('oklch(0.55 0.12 240)', 'oklch(0.45 0.10 240 / 0.10)', '#3377dd', 'chevron-down'),
            'INFO': ('oklch(0.60 0.02 200)', 'oklch(0.50 0.02 200 / 0.08)', '#778899', 'info'),
        }

        def esc(s):
            return (s or '').replace('&', '&amp;').replace('<', '&lt;').replace('>', '&gt;')

        vuln_rows = ''
        if vulns:
            for v in vulns:
                sc = sev_colors.get(v['severity'].upper(), sev_colors['INFO'])
                evidence = esc(v.get('evidence', '')).replace('\n', '<br>')
                vuln_rows += f'''
                <tr class="vuln-row" style="--row-severity: {sc[1]}; --sev-border: {sc[0]}">
                    <td><span class="severity-badge" style="--sev-bg: {sc[2]}"><i data-lucide="{sc[3]}"></i>{esc(v['severity'])}</span></td>
                    <td class="vuln-name">{esc(v['name'])}</td>
                    <td class="vuln-desc">{esc(v['description'])}</td>
                    <td class="vuln-evidence"><code>{evidence}</code></td>
                    <td class="vuln-remediation">{esc(v['remediation'])}</td>
                </tr>'''

        ok_rows = ''.join(
            f'<tr><td class="check-name">{esc(c["name"])}</td>'
            f'<td class="check-status ok"><i data-lucide="check"></i><span data-i18n="status_safe">Seguro</span></td></tr>'
            for c in ok_checks
        )
        skip_rows = ''.join(
            f'<tr><td class="check-name">{esc(s["name"])}</td>'
            f'<td class="check-status skip"><i data-lucide="x-circle"></i> {esc(s.get("reason", ""))}</td></tr>'
            for s in skipped_checks
        )

        donut_chart = self._chart_donut(vulns)
        pill_chart = self._chart_pill_pillars(vulns)
        sparkline = self._chart_sparkline()
        scan_elapsed = self.results.get('scan_elapsed', '')

        # ── Sección Análisis IA (solo si se ejecutó con --ai / --ai-adaptive) ──
        ai = self.results.get('ai_analysis')
        ai_section = ''
        if ai:
            score = int(ai.get('risk_score', 0) or 0)
            level = (ai.get('risk_level') or 'INFO').upper()
            level_label = {
                'CRITICAL': 'CRÍTICO', 'HIGH': 'ALTO', 'MEDIUM': 'MEDIO',
                'LOW': 'BAJO', 'INFO': 'INFO',
            }.get(level, level)
            risk_color = self.SEVERITY_COLORS.get(level, '#778899')
            pct = max(0, min(100, score)) / 100.0
            gauge = (
                f'<svg viewBox="0 0 140 140" width="150" height="150" style="display:block;margin:0 auto">'
                f'<circle cx="70" cy="70" r="54" fill="none" stroke="var(--border-glass)" stroke-width="11"/>'
                f'<circle cx="70" cy="70" r="54" fill="none" stroke="{risk_color}" stroke-width="11" '
                f'stroke-linecap="round" stroke-dasharray="{pct * 339.29:.2f} 339.29" '
                f'transform="rotate(-90 70 70)"/>'
                f'<text x="70" y="74" text-anchor="middle" fill="var(--text-primary)" '
                f'font-size="28" font-weight="800" font-family="Inter">{score}</text>'
                f'<text x="70" y="94" text-anchor="middle" fill="var(--text-muted)" '
                f'font-size="11" font-family="Inter">/100</text></svg>'
            )
            engine = ai.get('engine', 'rule-based')
            if engine == 'ollama':
                engine_badge = (f'<span class="engine-badge"><i data-lucide="bot"></i>'
                                f'🦙 {esc(ai.get("model") or "llama3.1")} <span class="engine-sub">· Ollama</span></span>')
            else:
                engine_badge = ('<span class="engine-badge"><i data-lucide="cpu"></i>'
                                '<span data-i18n="ai_local">análisis local basado en reglas</span></span>')

            summary = esc(ai.get('executive_summary', ''))

            fps = ai.get('false_positives', [])
            if fps:
                conf_style = {'high': 'conf-high', 'medium': 'conf-medium', 'low': 'conf-low'}
                conf_key = {'high': 'ai_conf_high', 'medium': 'ai_conf_medium', 'low': 'ai_conf_low'}
                conf_label = {'high': 'alta', 'medium': 'media', 'low': 'baja'}
                fp_html = '<div class="ai-fp-list">' + ''.join(
                    f'<div class="ai-fp-item">'
                    f'<span class="conf-badge {conf_style.get(fp.get("confidence", "low"), "conf-low")}" '
                    f'data-i18n="{conf_key.get(fp.get("confidence", "low"), "ai_conf_low")}">'
                    f'{conf_label.get(fp.get("confidence", "low"), "baja")}</span>'
                    f'<div><div class="fp-name">{esc(fp.get("name") or fp.get("finding") or "?")}</div>'
                    f'<div class="fp-reason">{esc(fp.get("reason", ""))}</div></div></div>'
                    for fp in fps
                ) + '</div>'
            else:
                fp_html = '<div class="ai-empty" data-i18n="ai_fp_none">No se marcaron falsos positivos.</div>'

            plan = ai.get('remediation_plan', [])
            if plan:
                rem_html = '<div class="ai-rem-list">' + ''.join(
                    f'<div class="ai-rem-item">'
                    f'<div class="ai-rem-num">{p.get("priority", "?")}</div>'
                    f'<div><span class="severity-badge" style="--sev-bg: {self.SEVERITY_COLORS.get(str(p.get("severity", "INFO")).upper(), "#778899")}">'
                    f'{esc(p.get("severity", ""))}</span> '
                    f'<span class="ai-rem-action">{esc(p.get("action", ""))}</span></div></div>'
                    for p in plan
                ) + '</div>'
            else:
                rem_html = '<div class="ai-empty" data-i18n="ai_fp_none">No se marcaron falsos positivos.</div>'

            obs = ai.get('observations', [])
            obs_html = ('<ul class="ai-obs-list">' + ''.join(
                f'<li>{esc(o)}</li>' for o in obs) + '</ul>') if obs else ''

            ad_paths = ai.get('ad_paths', [])
            if ad_paths:
                ad_items = ''.join(
                    f'<li><strong>{esc(p.get("id", "?"))}</strong> — {esc(p.get("name", ""))}: '
                    f'{esc(", ".join((p.get("then") or {}).get("run", [])) or "—")}'
                    + (f' <span class="ai-plan-skip">⏭ {esc(", ".join((p.get("then") or {}).get("skip", [])))}</span>'
                       if (p.get('then') or {}).get('skip') else '')
                    + '</li>'
                    for p in ad_paths
                )
                ad_html = (f'<div class="ai-card"><h3><i data-lucide="git-branch"></i>'
                           f'<span data-i18n="ai_ad_paths">Rutas de decisión AD (mindmap OCD)</span></h3>'
                           f'<ul class="ai-obs-list">{ad_items}</ul></div>')
            else:
                ad_html = ''

            adaptive_plan = ai.get('adaptive_plan')
            adaptive_html = ''
            if adaptive_plan:
                plan_stages = ''.join(
                    f'<div class="ai-plan-stage">'
                    f'<h4><span data-i18n="ai_plan_stage">Etapa</span> {st.get("stage")}</h4>'
                    f'<p>{esc(st.get("reasoning", ""))}</p>'
                    f'<div class="ai-plan-tools">' + ''.join(
                    f'<span class="ai-plan-tool">{esc(t)}</span>' for t in st.get('tools', [])) + '</div>'
                    + (f'<p class="ai-plan-skip">⏭ {esc(", ".join(st.get("skip", [])))} — {esc(st.get("skip_reason", ""))}</p>'
                       if st.get('skip') else '')
                    + '</div>'
                    for st in adaptive_plan
                )
                adaptive_html = (f'<div class="ai-card"><h3><i data-lucide="workflow"></i>'
                                 f'<span data-i18n="ai_plan">Plan adaptativo de la IA</span></h3>{plan_stages}</div>')

            ai_section = f'''
    <div class="section ai-section">
        <div class="section-title">
            <div class="icon-wrap"><i data-lucide="brain"></i></div>
            <span data-i18n="ai_title">Análisis IA</span>
            <span class="section-count"><span data-i18n="ai_engine">Motor</span>: {engine_badge}</span>
        </div>
        <div class="ai-grid">
            <div class="ai-risk-card chart-card">
                <div class="chart-card-title"><i data-lucide="gauge"></i><span data-i18n="ai_risk">Puntuación de riesgo</span></div>
                {gauge}
                <div class="risk-level" style="color:{risk_color}" data-i18n="ai_level_{level}">{level_label}</div>
            </div>
            <div class="ai-summary-card chart-card">
                <div class="chart-card-title"><i data-lucide="align-left"></i><span data-i18n="ai_summary">Resumen ejecutivo</span></div>
                <p class="ai-summary-text">{summary}</p>
            </div>
        </div>
        <div class="ai-card">
            <h3><i data-lucide="alert-triangle"></i><span data-i18n="ai_fp">Posibles falsos positivos</span></h3>
            {fp_html}
        </div>
        <div class="ai-card">
            <h3><i data-lucide="wrench"></i><span data-i18n="ai_remediation">Plan de remediación priorizado</span></h3>
            {rem_html}
        </div>
        {f'<div class="ai-card"><h3><i data-lucide="eye"></i><span data-i18n="ai_observations">Observaciones</span></h3>{obs_html}</div>' if obs_html else ''}
        {ad_html}
        {adaptive_html}
    </div>'''

        html = f'''<!DOCTYPE html>
<html lang="es" data-theme="dark">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>SKADI Scan · {esc(self.target)}</title>
<link rel="preconnect" href="https://fonts.googleapis.com">
<link href="https://fonts.googleapis.com/css2?family=Inter:wght@300;400;500;600;700;800&display=swap" rel="stylesheet">
<script src="https://unpkg.com/lucide@latest"></script>
<script src="https://cdnjs.cloudflare.com/ajax/libs/html2canvas/1.4.1/html2canvas.min.js"></script>
<script src="https://cdnjs.cloudflare.com/ajax/libs/jspdf/2.5.1/jspdf.umd.min.js"></script>
<style>
/* ══════════ GLASS AURELIA — Tokens ══════════ */
:root, [data-theme="dark"] {{
    --bg-body: #08080f;
    --text-primary: oklch(0.97 0.01 95);
    --text-secondary: oklch(1 0 0 / 0.55);
    --text-muted: oklch(1 0 0 / 0.35);
    --border-glass: oklch(1 0 0 / 0.12);
    --border-glass-strong: oklch(1 0 0 / 0.20);
    --border-glass-hover: oklch(1 0 0 / 0.30);
    --shadow-glass: 0 20px 60px -20px rgba(0,0,0,0.55);
    --shadow-hero: 0 32px 96px -24px rgba(0,0,0,0.8);
    --nav-bg: oklch(0.18 0.015 160 / 0.30);
    --nav-bg-supports: oklch(0.18 0.015 160 / 0.20);
    --glass-bg: oklch(0.12 0.02 240 / 0.08);
    --glass-bg-supports: oklch(0.12 0.02 240 / 0.05);
    --glass-bg-hover: oklch(0.12 0.02 240 / 0.16);
    --glass-table-bg: oklch(0.12 0.02 240 / 0.05);
    --hero-glass-bg: oklch(0.08 0.02 240 / 0.08);
    --hero-glass-bg-supports: oklch(0.08 0.02 240 / 0.06);
    --code-bg: oklch(0 0 0 / 0.30);
    --code-text: oklch(0.75 0.10 80);
    --orb-opacity: 0.10;
    --stat-shadow: 0 20px 60px -20px rgba(0,0,0,0.55);
    --toggle-bg: oklch(1 0 0 / 0.10);
    --toggle-active: oklch(1 0 0 / 0.25);
    --vuln-empty-color: oklch(0.65 0.18 150);
    --severity-filter: none;
    --icon-color: oklch(1 0 0 / 0.7);
    --icon-color-heading: oklch(1 0 0 / 0.8);
    --section-icon-bg: oklch(1 0 0 / 0.06);
    --chart-card-bg: oklch(0.12 0.02 240 / 0.06);
    --scroll-thumb: oklch(1 0 0 / 0.12);
    --scroll-thumb-hover: oklch(1 0 0 / 0.25);
    --thead-bg: oklch(1 0 0 / 0.03);
}}
[data-theme="light"] {{
    --bg-body: oklch(0.98 0.005 95);
    --text-primary: oklch(0.18 0.015 160);
    --text-secondary: oklch(0 0 0 / 0.50);
    --text-muted: oklch(0 0 0 / 0.30);
    --border-glass: oklch(0 0 0 / 0.08);
    --border-glass-strong: oklch(0 0 0 / 0.15);
    --border-glass-hover: oklch(0 0 0 / 0.25);
    --shadow-glass: 0 20px 60px -20px rgba(0,0,0,0.10);
    --shadow-hero: 0 32px 96px -24px rgba(0,0,0,0.12);
    --nav-bg: oklch(0.98 0.005 95 / 0.70);
    --nav-bg-supports: oklch(0.98 0.005 95 / 0.60);
    --glass-bg: oklch(0.18 0.015 160 / 0.04);
    --glass-bg-supports: oklch(0.18 0.015 160 / 0.03);
    --glass-bg-hover: oklch(0.18 0.015 160 / 0.08);
    --glass-table-bg: oklch(0.18 0.015 160 / 0.03);
    --hero-glass-bg: oklch(0.18 0.015 160 / 0.04);
    --hero-glass-bg-supports: oklch(0.18 0.015 160 / 0.02);
    --code-bg: oklch(0 0 0 / 0.06);
    --code-text: oklch(0.35 0.08 80);
    --orb-opacity: 0.04;
    --stat-shadow: 0 20px 60px -20px rgba(0,0,0,0.08);
    --toggle-bg: oklch(0 0 0 / 0.06);
    --toggle-active: oklch(0 0 0 / 0.15);
    --vuln-empty-color: oklch(0.38 0.085 160);
    --severity-filter: brightness(0.9);
    --icon-color: oklch(0 0 0 / 0.5);
    --icon-color-heading: oklch(0 0 0 / 0.7);
    --section-icon-bg: oklch(0 0 0 / 0.04);
    --chart-card-bg: oklch(0.18 0.015 160 / 0.04);
    --scroll-thumb: oklch(0 0 0 / 0.15);
    --scroll-thumb-hover: oklch(0 0 0 / 0.25);
    --thead-bg: oklch(0 0 0 / 0.02);
}}
* {{ margin: 0; padding: 0; box-sizing: border-box; }}
body {{
    font-family: 'Inter', system-ui, -apple-system, sans-serif;
    background: var(--bg-body);
    color: var(--text-primary);
    min-height: 100vh; overflow-x: hidden;
    transition: background 0.4s ease, color 0.4s ease;
}}
::-webkit-scrollbar {{ width: 8px; }}
::-webkit-scrollbar-track {{ background: transparent; }}
::-webkit-scrollbar-thumb {{ background: var(--scroll-thumb); border-radius: 999px; }}
::-webkit-scrollbar-thumb:hover {{ background: var(--scroll-thumb-hover); }}
i[data-lucide] {{ display: inline-block; vertical-align: middle; stroke: currentColor; width: 16px; height: 16px; }}

/* ── Fondos dinámicos ── */
.bg-dynamic {{ position: fixed; inset: 0; z-index: 0; transition: opacity 0.6s ease; pointer-events: none; }}
.bg-dark {{
    background:
        radial-gradient(ellipse 80% 60% at 10% 20%, oklch(0.35 0.10 260 / 0.12) 0%, transparent 60%),
        radial-gradient(ellipse 60% 50% at 90% 80%, oklch(0.40 0.12 160 / 0.08) 0%, transparent 60%),
        radial-gradient(ellipse 50% 40% at 50% 50%, oklch(0.20 0.05 280 / 0.20) 0%, transparent 70%),
        radial-gradient(circle at 30% 40%, oklch(0.50 0.15 30 / 0.06) 0%, transparent 40%),
        radial-gradient(circle at 80% 20%, oklch(0.45 0.18 200 / 0.05) 0%, transparent 40%);
}}
.bg-light {{
    background:
        radial-gradient(ellipse 60% 50% at 20% 30%, oklch(0.55 0.10 160 / 0.06) 0%, transparent 60%),
        radial-gradient(ellipse 50% 40% at 80% 70%, oklch(0.50 0.08 260 / 0.05) 0%, transparent 60%),
        radial-gradient(ellipse 40% 30% at 50% 50%, oklch(0.45 0.06 30 / 0.04) 0%, transparent 50%);
}}
.orb {{
    position: fixed; border-radius: 50%; pointer-events: none;
    filter: blur(120px); opacity: var(--orb-opacity);
    animation: orbFloat 20s ease-in-out infinite alternate;
    z-index: 0; transition: opacity 0.6s ease;
}}
.orb-1 {{ width: 600px; height: 600px; top: -150px; left: -150px; background: oklch(0.50 0.18 160); animation-duration: 25s; }}
.orb-2 {{ width: 500px; height: 500px; bottom: -100px; right: -100px; background: oklch(0.50 0.18 30); animation-duration: 20s; animation-delay: -5s; }}
.orb-3 {{ width: 400px; height: 400px; top: 50%; left: 60%; background: oklch(0.40 0.15 260); animation-duration: 30s; animation-delay: -10s; }}
@keyframes orbFloat {{
    0% {{ transform: translate(0, 0) scale(1); }}
    33% {{ transform: translate(30px, -40px) scale(1.1); }}
    66% {{ transform: translate(-20px, 30px) scale(0.9); }}
    100% {{ transform: translate(40px, -20px) scale(1.05); }}
}}
@keyframes fadeUp {{ from {{ opacity: 0; transform: translateY(20px); }} to {{ opacity: 1; transform: translateY(0); }} }}
@keyframes spin {{ from {{ transform: rotate(0deg); }} to {{ transform: rotate(360deg); }} }}

.container {{ position: relative; z-index: 1; max-width: 1200px; margin: 0 auto; padding: 0 24px 80px; }}

/* ══════ NAV — Píldora flotante ══════ */
.nav-pill {{ position: sticky; top: 16px; z-index: 50; width: 100%; padding: 0 4px; margin-bottom: 40px; }}
.nav-inner {{
    max-width: 860px; margin: 0 auto;
    display: flex; align-items: center; justify-content: space-between;
    height: 56px; padding: 0 8px 0 20px;
    border-radius: 999px;
    border: 1px solid var(--border-glass);
    background: var(--nav-bg);
    backdrop-filter: blur(24px); -webkit-backdrop-filter: blur(24px);
    box-shadow: 0 10px 40px -10px rgba(0,0,0,0.5);
    transition: background 0.4s ease, border-color 0.4s ease;
}}
@supports (backdrop-filter: blur(24px)) {{ .nav-inner {{ background: var(--nav-bg-supports); }} }}
.nav-logo {{ display: flex; align-items: center; gap: 10px; font-weight: 700; font-size: 1.1rem; color: var(--text-primary); text-decoration: none; }}
.nav-logo-shield {{
    width: 32px; height: 32px; border-radius: 8px;
    background: linear-gradient(135deg, oklch(0.45 0.12 160) 0%, oklch(0.30 0.08 170) 100%);
    display: flex; align-items: center; justify-content: center;
    color: #fff; box-shadow: 0 0 20px oklch(0.45 0.12 160 / 0.3);
}}
.nav-controls {{ display: flex; align-items: center; gap: 8px; }}
.btn-pdf {{
    display: inline-flex; align-items: center; gap: 6px;
    height: 34px; padding: 0 14px; border-radius: 999px;
    border: 1px solid var(--border-glass);
    background: var(--toggle-bg); color: var(--text-secondary);
    cursor: pointer; font-size: 0.75rem; font-weight: 600;
    font-family: 'Inter', sans-serif;
    transition: all 0.25s ease;
}}
.btn-pdf:hover {{ background: var(--toggle-active); color: var(--text-primary); border-color: var(--border-glass-hover); }}
.btn-pdf i {{ width: 14px; height: 14px; }}
.nav-toggles {{ display: flex; align-items: center; gap: 2px; background: var(--toggle-bg); padding: 3px; border-radius: 999px; transition: background 0.4s ease; }}
.toggle-btn {{
    width: 34px; height: 34px; border: none; border-radius: 999px;
    background: transparent; color: var(--text-secondary);
    cursor: pointer; display: flex; align-items: center; justify-content: center;
    transition: all 0.25s ease; line-height: 1;
}}
.toggle-btn i {{ width: 15px; height: 15px; }}
.toggle-btn:hover {{ color: var(--text-primary); }}
.toggle-btn.active {{ background: var(--toggle-active); color: var(--text-primary); box-shadow: 0 2px 8px rgba(0,0,0,0.15); }}
.toggle-btn.lang-btn {{ font-size: 11px; font-weight: 700; letter-spacing: 0.03em; width: 30px; height: 30px; }}
.nav-divider {{ width: 1px; height: 20px; background: var(--border-glass); margin: 0 2px; }}

/* ══════ HERO ══════ */
.hero {{
    border-radius: 2.5rem; border: 1px solid var(--border-glass-strong);
    background: var(--hero-glass-bg);
    backdrop-filter: blur(48px); -webkit-backdrop-filter: blur(48px);
    padding: 48px 40px 40px; margin-bottom: 32px;
    box-shadow: var(--shadow-hero);
    position: relative; overflow: hidden;
    transition: background 0.4s ease, border-color 0.4s ease;
    animation: fadeUp 0.6s ease-out;
}}
@supports (backdrop-filter: blur(48px)) {{ .hero {{ background: var(--hero-glass-bg-supports); }} }}
.hero::before {{
    content: ''; position: absolute; inset: 0; border-radius: 2.5rem; padding: 1px;
    background: linear-gradient({hero_gradient});
    -webkit-mask: linear-gradient(#fff 0 0) content-box, linear-gradient(#fff 0 0);
    mask: linear-gradient(#fff 0 0) content-box, linear-gradient(#fff 0 0);
    -webkit-mask-composite: xor; mask-composite: exclude;
    pointer-events: none;
}}
.hero-content {{ position: relative; z-index: 1; display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between; gap: 24px; }}
.hero-left h1 {{
    font-size: 2rem; font-weight: 700; letter-spacing: -0.02em;
    background: linear-gradient(135deg, var(--text-primary) 0%, oklch(0.65 0.10 160) 100%);
    -webkit-background-clip: text; -webkit-text-fill-color: transparent; background-clip: text;
    display: flex; align-items: center; gap: 12px;
}}
.hero-left h1 i {{ -webkit-text-fill-color: currentColor; width: 28px; height: 28px; }}
.hero-left .meta {{ margin-top: 10px; display: flex; gap: 20px; flex-wrap: wrap; color: var(--text-secondary); font-size: 0.85rem; }}
.hero-left .meta span {{ display: inline-flex; align-items: center; gap: 6px; }}
.hero-left .meta i {{ width: 14px; height: 14px; }}
.hero-right {{ text-align: right; }}
.hero-status {{ font-size: 1.1rem; font-weight: 600; color: var(--text-primary); display: inline-flex; align-items: center; gap: 8px; }}
.hero-status i {{ width: 20px; height: 20px; }}
.hero-sub {{ margin-top: 6px; font-size: 0.85rem; color: var(--text-muted); display: flex; align-items: center; gap: 6px; justify-content: flex-end; }}
.hero-sub i {{ width: 12px; height: 12px; }}

/* ══════ STATS ══════ */
.stats-grid {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(160px, 1fr)); gap: 16px; margin-bottom: 40px; animation: fadeUp 0.6s ease-out 0.1s both; }}
.stat-card {{
    border-radius: 1.5rem; border: 1px solid var(--border-glass);
    background: var(--glass-bg);
    backdrop-filter: blur(20px); -webkit-backdrop-filter: blur(20px);
    padding: 24px 20px; text-align: center;
    transition: all 0.3s ease; box-shadow: var(--stat-shadow); cursor: default;
}}
@supports (backdrop-filter: blur(20px)) {{ .stat-card {{ background: var(--glass-bg-supports); }} }}
.stat-card:hover {{ transform: translateY(-4px); border-color: var(--border-glass-hover); background: var(--glass-bg-hover); box-shadow: 0 28px 70px -20px rgba(0,0,0,0.5); }}
.stat-icon {{ margin-bottom: 8px; }}
.stat-icon i {{ width: 26px; height: 26px; }}
.stat-number {{ font-size: 2.5rem; font-weight: 800; letter-spacing: -0.03em; line-height: 1; transition: color 0.4s ease; }}
.stat-label {{ margin-top: 6px; font-size: 0.78rem; font-weight: 500; color: var(--text-muted); text-transform: uppercase; letter-spacing: 0.05em; }}
.stat-card.vulns .stat-number, .stat-card.vulns .stat-icon i {{ color: oklch(0.65 0.22 30); stroke: oklch(0.65 0.22 30); }}
.stat-card.total .stat-number, .stat-card.total .stat-icon i {{ color: var(--text-primary); stroke: var(--icon-color-heading); }}
.stat-card.clean .stat-number, .stat-card.clean .stat-icon i {{ color: oklch(0.65 0.18 150); stroke: oklch(0.65 0.18 150); }}
.stat-card.skipped .stat-number, .stat-card.skipped .stat-icon i {{ color: oklch(0.60 0.05 80); stroke: oklch(0.60 0.05 80); }}

/* ══════ CHARTS ══════ */
.charts-grid {{ display: grid; grid-template-columns: 1fr 1fr; gap: 16px; margin-bottom: 32px; animation: fadeUp 0.6s ease-out 0.15s both; }}
.chart-card {{
    border-radius: 1.5rem; border: 1px solid var(--border-glass);
    background: var(--chart-card-bg);
    backdrop-filter: blur(20px); -webkit-backdrop-filter: blur(20px);
    padding: 24px; box-shadow: var(--shadow-glass);
    transition: all 0.3s ease;
}}
.chart-card.full {{ grid-column: 1 / -1; }}
.chart-card:hover {{ border-color: var(--border-glass-hover); }}
.chart-card-title {{ font-size: 0.82rem; font-weight: 600; color: var(--text-muted); text-transform: uppercase; letter-spacing: 0.04em; margin-bottom: 16px; display: flex; align-items: center; gap: 8px; }}
.chart-card-title i {{ width: 14px; height: 14px; }}
.chart-container {{ text-align: center; }}
.chart-legend {{ display: flex; flex-wrap: wrap; justify-content: center; gap: 10px; margin-top: 14px; }}
.legend-item {{ display: inline-flex; align-items: center; gap: 6px; font-size: 0.75rem; color: var(--text-secondary); font-weight: 500; }}
.legend-dot {{ width: 8px; height: 8px; border-radius: 2px; display: inline-block; }}

/* ══════ SECTION TITLES ══════ */
.section {{ animation: fadeUp 0.6s ease-out 0.2s both; }}
.section-title {{ display: flex; align-items: center; gap: 10px; font-size: 1.3rem; font-weight: 600; margin-bottom: 16px; color: var(--text-primary); }}
.section-title .icon-wrap {{
    width: 32px; height: 32px; border-radius: 10px;
    display: flex; align-items: center; justify-content: center;
    border: 1px solid var(--border-glass); background: var(--section-icon-bg);
    backdrop-filter: blur(8px);
}}
.section-title .icon-wrap i {{ width: 16px; height: 16px; color: var(--icon-color-heading); stroke: var(--icon-color-heading); }}
.section-count {{ margin-left: auto; font-size: 0.82rem; color: var(--text-muted); font-weight: 400; display: inline-flex; align-items: center; gap: 6px; }}
.section-count i {{ width: 12px; height: 12px; }}

/* ══════ GLASS TABLE ══════ */
.glass-table-wrap {{
    border-radius: 1.5rem; border: 1px solid var(--border-glass);
    background: var(--glass-table-bg);
    backdrop-filter: blur(20px); -webkit-backdrop-filter: blur(20px);
    overflow: hidden; margin-bottom: 32px; box-shadow: var(--shadow-glass);
    transition: background 0.4s ease, border-color 0.4s ease;
}}
.glass-table {{ width: 100%; border-collapse: collapse; }}
.glass-table thead th {{
    padding: 16px 20px; text-align: left; font-size: 0.78rem; font-weight: 600;
    text-transform: uppercase; letter-spacing: 0.06em; color: var(--text-muted);
    background: var(--thead-bg); border-bottom: 1px solid var(--border-glass);
}}
.glass-table tbody tr {{ border-bottom: 1px solid var(--border-glass); transition: background 0.2s ease; }}
.glass-table tbody tr:last-child {{ border-bottom: none; }}
.glass-table tbody td {{ padding: 14px 20px; font-size: 0.88rem; color: var(--text-secondary); transition: color 0.4s ease; }}
.vuln-row td:first-child {{ border-left: 3px solid var(--sev-border); }}
.vuln-row:hover {{ background: var(--row-severity) !important; }}
.severity-badge {{
    display: inline-flex; align-items: center; gap: 5px;
    padding: 3px 10px; border-radius: 999px;
    font-size: 0.7rem; font-weight: 700; letter-spacing: 0.03em;
    text-transform: uppercase; color: #fff;
    background: var(--sev-bg); border: 1px solid oklch(1 0 0 / 0.15);
    filter: var(--severity-filter);
}}
.severity-badge i {{ width: 11px; height: 11px; stroke: #fff; }}
.vuln-name {{ font-weight: 600; color: var(--text-primary); }}
.vuln-evidence code {{
    display: block; max-height: 100px; overflow-y: auto;
    font-size: 0.78rem; background: var(--code-bg); color: var(--code-text);
    padding: 8px 10px; border-radius: 8px; border: 1px solid var(--border-glass);
    line-height: 1.4; transition: background 0.4s ease, color 0.4s ease;
}}
.vuln-remediation {{ font-size: 0.82rem; color: oklch(0.65 0.18 150); }}
.check-name {{ font-weight: 500; color: var(--text-primary); }}
.check-status {{ display: flex; align-items: center; gap: 6px; }}
.check-status i {{ width: 15px; height: 15px; }}
.check-status.ok {{ color: oklch(0.65 0.18 150); font-weight: 500; }}
.check-status.ok i {{ stroke: oklch(0.65 0.18 150); }}
.check-status.skip {{ color: oklch(0.60 0.05 80); font-size: 0.82rem; }}
.check-status.skip i {{ stroke: oklch(0.60 0.05 80); }}
.vuln-empty td {{ text-align: center; padding: 40px 20px; color: var(--vuln-empty-color); display: flex; align-items: center; justify-content: center; gap: 10px; border: none; }}
.vuln-empty i {{ width: 24px; height: 24px; stroke: var(--vuln-empty-color); }}

/* ══════ FOOTER ══════ */
.footer {{
    margin-top: 48px; padding-top: 24px; border-top: 1px solid var(--border-glass);
    display: flex; justify-content: space-between; align-items: center;
    flex-wrap: wrap; gap: 12px; color: var(--text-muted); font-size: 0.82rem;
}}
.footer-brand {{ display: flex; align-items: center; gap: 8px; font-weight: 500; color: var(--text-secondary); }}
.footer-brand i {{ width: 16px; height: 16px; }}

/* ══════ PRINT / PDF ══════ */
@media print {{
    body {{ background: #fff !important; -webkit-print-color-adjust: exact; print-color-adjust: exact; }}
    .nav-pill, .orb, .bg-dynamic, .btn-pdf {{ display: none !important; }}
    .glass-table-wrap, .chart-card, .hero {{ break-inside: avoid; }}
    @page {{ margin: 1.2cm; size: A4 portrait; }}
}}

/* ══════ RESPONSIVE ══════ */
@media (max-width: 768px) {{
    .container {{ padding: 0 16px 40px; }}
    .charts-grid {{ grid-template-columns: 1fr; }}
    .hero {{ padding: 28px 20px; border-radius: 1.5rem; }}
    .hero-left h1 {{ font-size: 1.4rem; }}
    .hero-right {{ text-align: left; }}
    .hero-sub {{ justify-content: flex-start; }}
    .hero-content {{ flex-direction: column; align-items: flex-start; }}
    .stats-grid {{ grid-template-columns: repeat(2, 1fr); gap: 12px; }}
    .stat-card {{ padding: 16px; }}
    .stat-number {{ font-size: 1.8rem; }}
    .glass-table-wrap {{ border-radius: 1rem; overflow-x: auto; }}
    .glass-table thead th, .glass-table tbody td {{ padding: 10px 12px; font-size: 0.8rem; white-space: nowrap; }}
    .nav-pill {{ padding: 0 8px; }}
    .nav-inner {{ height: 48px; padding: 0 4px 0 14px; }}
    .nav-logo span {{ display: none; }}
    .btn-pdf span {{ display: none; }}
    .btn-pdf {{ padding: 0 10px; }}
}}
@media (max-width: 480px) {{
    .stats-grid {{ grid-template-columns: 1fr 1fr; gap: 8px; }}
    .stat-card {{ padding: 12px; }}
    .stat-number {{ font-size: 1.5rem; }}
}}
/* ══════ AI ANALYSIS ══════ */
.ai-grid {{ display: grid; grid-template-columns: 320px 1fr; gap: 16px; margin-bottom: 16px; }}
.ai-risk-card {{ text-align: center; }}
.ai-summary-card {{ display: flex; flex-direction: column; }}
.risk-level {{ font-weight: 700; margin-top: 12px; letter-spacing: 0.02em; font-size: 1rem; }}
.ai-summary-text {{ font-size: 0.93rem; line-height: 1.7; color: var(--text-secondary); }}
.ai-card {{
    border-radius: 1.5rem; border: 1px solid var(--border-glass);
    background: var(--chart-card-bg); padding: 24px; margin-bottom: 16px;
    box-shadow: var(--shadow-glass); animation: fadeUp 0.6s ease-out 0.2s both;
}}
.ai-card h3 {{
    font-size: 0.82rem; font-weight: 600; color: var(--text-muted);
    text-transform: uppercase; letter-spacing: 0.04em; margin-bottom: 14px;
    display: flex; align-items: center; gap: 8px;
}}
.ai-card h3 i {{ width: 14px; height: 14px; }}
.engine-badge {{ display: inline-flex; align-items: center; gap: 6px; font-size: 0.75rem; font-weight: 600; color: var(--text-secondary); text-transform: none; letter-spacing: 0; }}
.engine-badge i {{ width: 14px; height: 14px; }}
.engine-sub {{ color: var(--text-muted); }}
.ai-fp-list {{ display: flex; flex-direction: column; gap: 10px; }}
.ai-fp-item {{
    display: flex; align-items: flex-start; gap: 10px; padding: 12px 14px;
    border-radius: 12px; background: var(--glass-bg); border: 1px solid var(--border-glass);
}}
.fp-name {{ font-weight: 600; font-size: 0.85rem; color: var(--text-primary); }}
.fp-reason {{ font-size: 0.8rem; color: var(--text-muted); margin-top: 2px; }}
.conf-badge {{ font-size: 0.68rem; font-weight: 700; padding: 3px 8px; border-radius: 999px; white-space: nowrap; text-transform: capitalize; }}
.conf-high {{ background: oklch(0.58 0.22 30 / 0.15); color: oklch(0.70 0.22 30); }}
.conf-medium {{ background: oklch(0.65 0.16 70 / 0.15); color: oklch(0.76 0.17 70); }}
.conf-low {{ background: oklch(0.55 0.12 240 / 0.15); color: oklch(0.68 0.14 240); }}
.ai-empty {{ font-size: 0.85rem; color: var(--text-muted); }}
.ai-rem-list {{ display: flex; flex-direction: column; gap: 10px; }}
.ai-rem-item {{
    display: flex; gap: 12px; padding: 12px 14px; border-radius: 12px;
    background: var(--glass-bg); border: 1px solid var(--border-glass); align-items: flex-start;
}}
.ai-rem-num {{
    width: 26px; height: 26px; min-width: 26px; border-radius: 50%;
    background: var(--toggle-active); display: flex; align-items: center; justify-content: center;
    font-weight: 700; font-size: 0.8rem; margin-top: 2px;
}}
.ai-rem-action {{ font-size: 0.88rem; color: var(--text-secondary); line-height: 1.5; }}
.ai-obs-list {{ margin: 0; padding-left: 18px; display: flex; flex-direction: column; gap: 6px; }}
.ai-obs-list li {{ font-size: 0.85rem; color: var(--text-secondary); }}
.ai-plan-stage {{ margin-bottom: 14px; }}
.ai-plan-stage h4 {{ font-size: 0.8rem; font-weight: 700; margin-bottom: 4px; display: flex; align-items: center; gap: 6px; color: var(--text-primary); text-transform: none; letter-spacing: 0; }}
.ai-plan-stage p {{ font-size: 0.8rem; color: var(--text-muted); margin-bottom: 8px; }}
.ai-plan-tools {{ display: flex; flex-wrap: wrap; gap: 6px; }}
.ai-plan-tool {{ font-size: 0.72rem; font-weight: 600; padding: 3px 10px; border-radius: 999px; background: var(--toggle-bg); border: 1px solid var(--border-glass); font-family: 'JetBrains Mono', monospace; }}
.ai-plan-skip {{ font-size: 0.78rem; color: oklch(0.70 0.15 70); margin-top: 8px; }}
@media (max-width: 768px) {{ .ai-grid {{ grid-template-columns: 1fr; }} }}
html {{ scroll-behavior: smooth; }}
</style>
</head>
<body>
<div class="bg-dynamic bg-dark" id="bgDark"></div>
<div class="bg-dynamic bg-light" id="bgLight" style="opacity:0"></div>
<div class="orb orb-1"></div>
<div class="orb orb-2"></div>
<div class="orb orb-3"></div>

<nav class="nav-pill">
    <div class="nav-inner">
        <a class="nav-logo" href="#">
            <div class="nav-logo-shield"><i data-lucide="shield" style="stroke:#fff;stroke-width:2.5"></i></div>
            <span>SKADI</span>
        </a>
        <div class="nav-controls">
            <button class="btn-pdf" onclick="exportPDF()" title="Export PDF">
                <i data-lucide="file-down"></i><span data-i18n="pdf_btn">PDF</span>
            </button>
            <div class="nav-toggles">
                <button class="toggle-btn theme-btn active" data-theme="dark" onclick="setTheme('dark')" title="Dark mode"><i data-lucide="moon"></i></button>
                <button class="toggle-btn theme-btn" data-theme="light" onclick="setTheme('light')" title="Light mode"><i data-lucide="sun"></i></button>
                <div class="nav-divider"></div>
                <button class="toggle-btn lang-btn active" data-lang="es" onclick="setLanguage('es')">ES</button>
                <button class="toggle-btn lang-btn" data-lang="en" onclick="setLanguage('en')">EN</button>
            </div>
        </div>
    </div>
</nav>

<div class="container">
    <section class="hero">
        <div class="hero-content">
            <div class="hero-left">
                <h1><i data-lucide="scroll-text" style="stroke:var(--text-primary)"></i><span data-i18n="scan_report">Informe de Escaneo</span></h1>
                <div class="meta">
                    <span><i data-lucide="crosshair"></i>{esc(self.target)}</span>
                    <span><i data-lucide="calendar"></i>{self.timestamp}</span>
                    {f'<span><i data-lucide="timer"></i>{scan_elapsed}</span>' if scan_elapsed else ''}
                </div>
            </div>
            <div class="hero-right">
                <div class="hero-status">
                    <i data-lucide="{hero_icon}" style="stroke:{hero_icon_color}"></i>
                    <span data-i18n="hero_status_{min(vulns_found, 2)}">
                        {'No se detectaron vulnerabilidades' if vulns_found == 0 else ('1 vulnerabilidad encontrada' if vulns_found == 1 else f'{vulns_found} vulnerabilidades encontradas')}
                    </span>
                </div>
                <div class="hero-sub">
                    <i data-lucide="list-checks"></i>
                    <span data-i18n="hero_checks">{total} comprobaciones ejecutadas</span>
                </div>
            </div>
        </div>
    </section>

    <div class="stats-grid">
        <div class="stat-card total"><div class="stat-icon"><i data-lucide="list-checks"></i></div><div class="stat-number">{total}</div><div class="stat-label" data-i18n="stat_total">Total Checks</div></div>
        <div class="stat-card vulns"><div class="stat-icon"><i data-lucide="alert-circle"></i></div><div class="stat-number">{vulns_found}</div><div class="stat-label" data-i18n="stat_vulns">Vulnerabilidades</div></div>
        <div class="stat-card clean"><div class="stat-icon"><i data-lucide="check-circle"></i></div><div class="stat-number">{ok_count}</div><div class="stat-label" data-i18n="stat_clean">Seguros</div></div>
        <div class="stat-card skipped"><div class="stat-icon"><i data-lucide="skip-forward"></i></div><div class="stat-number">{skipped}</div><div class="stat-label" data-i18n="stat_skipped">Omitidos</div></div>
    </div>

    <div class="charts-grid">
        <div class="chart-card">
            <div class="chart-card-title"><i data-lucide="pie-chart"></i><span data-i18n="chart_donut">Distribución de Severidad</span></div>
            {donut_chart}
        </div>
        <div class="chart-card">
            <div class="chart-card-title"><i data-lucide="bar-chart-3"></i><span data-i18n="chart_pillars">Resultados por Severidad</span></div>
            {pill_chart}
        </div>
        <div class="chart-card full">
            <div class="chart-card-title"><i data-lucide="trending-up"></i><span data-i18n="chart_sparkline">Actividad de Escaneo</span></div>
            <div style="display:grid;grid-template-columns:1fr auto;gap:20px;align-items:center">
                <div>{sparkline}</div>
                <div style="text-align:right;white-space:nowrap">
                    <div style="font-size:1.8rem;font-weight:700;color:var(--text-primary)">{total}</div>
                    <div style="font-size:0.75rem;color:var(--text-muted);text-transform:uppercase;letter-spacing:0.04em" data-i18n="sparkline_label">Checks Ejecutados</div>
                </div>
            </div>
        </div>
    </div>

    <div class="section">
        <div class="section-title">
            <div class="icon-wrap"><i data-lucide="bug"></i></div>
            <span data-i18n="title_vulns">Vulnerabilidades encontradas</span>
            <span class="section-count"><i data-lucide="list"></i><span data-i18n="results_count">{len(vulns)} resultados</span></span>
        </div>
        <div class="glass-table-wrap">
            <table class="glass-table">
                <thead><tr>
                    <th style="width:110px" data-i18n="th_severity">Severidad</th>
                    <th style="width:220px" data-i18n="th_name">Nombre</th>
                    <th data-i18n="th_description">Descripción</th>
                    <th style="width:280px" data-i18n="th_evidence">Evidencia</th>
                    <th data-i18n="th_remediation">Remediación</th>
                </tr></thead>
                <tbody>
                    {vuln_rows if vuln_rows else f'''<tr class="vuln-empty"><td colspan="5">
                        <i data-lucide="shield-check"></i>
                        <span data-i18n="no_vulns">No se encontraron vulnerabilidades. Buen trabajo</span>
                    </td></tr>'''}
                </tbody>
            </table>
        </div>
    </div>

    {f'''
    <div class="section">
        <div class="section-title">
            <div class="icon-wrap"><i data-lucide="check-circle"></i></div>
            <span data-i18n="title_clean">Comprobaciones seguras</span>
            <span class="section-count"><i data-lucide="list"></i><span data-i18n="checks_count">{len(ok_checks)} checks</span></span>
        </div>
        <div class="glass-table-wrap">
            <table class="glass-table">
                <thead><tr><th data-i18n="th_check">Comprobación</th><th style="width:120px" data-i18n="th_status">Estado</th></tr></thead>
                <tbody>{ok_rows}</tbody>
            </table>
        </div>
    </div>''' if ok_checks else ''}

    {f'''
    <div class="section">
        <div class="section-title">
            <div class="icon-wrap"><i data-lucide="x-circle"></i></div>
            <span data-i18n="title_skipped">Comprobaciones omitidas</span>
            <span class="section-count"><i data-lucide="list"></i><span data-i18n="skipped_count">{len(skipped_checks)} checks</span></span>
        </div>
        <div class="glass-table-wrap">
            <table class="glass-table">
                <thead><tr><th data-i18n="th_check">Comprobación</th><th style="width:250px" data-i18n="th_reason">Motivo</th></tr></thead>
                <tbody>{skip_rows}</tbody>
            </table>
        </div>
    </div>''' if skipped_checks else ''}

    {ai_section}

    <footer class="footer">
        <div class="footer-brand"><i data-lucide="swords"></i><span data-i18n="footer_brand">SKADI v{VERSION} · Multi-Tool Vulnerability Scanner + IA</span></div>
        <div style="display:flex;align-items:center;gap:6px">
            <i data-lucide="calendar" style="width:12px;height:12px"></i>
            <span data-i18n="footer_generated">Generado el</span> {datetime.now().strftime('%d/%m/%Y')}
            <span data-i18n="footer_at">a las</span> {datetime.now().strftime('%H:%M')}
        </div>
    </footer>
</div>

<script>
const i18n = {{
    es: {{
        scan_report: "Informe de Escaneo",
        hero_status_0: "No se detectaron vulnerabilidades",
        hero_status_1: "1 vulnerabilidad encontrada",
        hero_status_2: "{vulns_found} vulnerabilidades encontradas",
        hero_checks: "{total} comprobaciones ejecutadas",
        stat_total: "Total Checks", stat_vulns: "Vulnerabilidades",
        stat_clean: "Seguros", stat_skipped: "Omitidos",
        chart_donut: "Distribución de Severidad",
        chart_pillars: "Resultados por Severidad",
        chart_sparkline: "Actividad de Escaneo",
        sparkline_label: "Checks Ejecutados",
        title_vulns: "Vulnerabilidades encontradas",
        title_clean: "Comprobaciones seguras",
        title_skipped: "Comprobaciones omitidas",
        results_count: "{len(vulns)} resultados",
        checks_count: "{len(ok_checks)} checks",
        skipped_count: "{len(skipped_checks)} checks",
        th_severity: "Severidad", th_name: "Nombre", th_description: "Descripción",
        th_evidence: "Evidencia", th_remediation: "Remediación",
        th_check: "Comprobación", th_status: "Estado", th_reason: "Motivo",
        status_safe: "Seguro",
        no_vulns: "No se encontraron vulnerabilidades. Buen trabajo",
        ai_title: "Análisis IA", ai_engine: "Motor",
        ai_risk: "Puntuación de riesgo", ai_summary: "Resumen ejecutivo",
        ai_fp: "Posibles falsos positivos", ai_fp_none: "No se marcaron falsos positivos.",
        ai_remediation: "Plan de remediación priorizado", ai_observations: "Observaciones",
        ai_plan: "Plan adaptativo de la IA", ai_plan_stage: "Etapa",
        ai_ad_paths: "Rutas de decisión AD (mindmap OCD)",
        ai_local: "análisis local basado en reglas",
        ai_conf_high: "alta", ai_conf_medium: "media", ai_conf_low: "baja",
        ai_level_CRITICAL: "CRÍTICO", ai_level_HIGH: "ALTO", ai_level_MEDIUM: "MEDIO",
        ai_level_LOW: "BAJO", ai_level_INFO: "INFO",
        footer_brand: "SKADI v{VERSION} · Multi-Tool Vulnerability Scanner + IA",
        footer_generated: "Generado el", footer_at: "a las",
        pdf_btn: "PDF", pdf_exporting: "Exportando...",
    }},
    en: {{
        scan_report: "Scan Report",
        hero_status_0: "No vulnerabilities detected",
        hero_status_1: "1 vulnerability found",
        hero_status_2: "{vulns_found} vulnerabilities found",
        hero_checks: "{total} checks executed",
        stat_total: "Total Checks", stat_vulns: "Vulnerabilities",
        stat_clean: "Secure", stat_skipped: "Skipped",
        chart_donut: "Severity Distribution",
        chart_pillars: "Results by Severity",
        chart_sparkline: "Scan Activity",
        sparkline_label: "Checks Executed",
        title_vulns: "Vulnerabilities Found",
        title_clean: "Secure Checks",
        title_skipped: "Skipped Checks",
        results_count: "{len(vulns)} results",
        checks_count: "{len(ok_checks)} checks",
        skipped_count: "{len(skipped_checks)} checks",
        th_severity: "Severity", th_name: "Name", th_description: "Description",
        th_evidence: "Evidence", th_remediation: "Remediation",
        th_check: "Check", th_status: "Status", th_reason: "Reason",
        status_safe: "Secure",
        no_vulns: "No vulnerabilities found. Great work",
        ai_title: "AI Analysis", ai_engine: "Engine",
        ai_risk: "Risk Score", ai_summary: "Executive Summary",
        ai_fp: "Possible False Positives", ai_fp_none: "No false positives flagged.",
        ai_remediation: "Prioritized Remediation Plan", ai_observations: "Observations",
        ai_plan: "AI Adaptive Plan", ai_plan_stage: "Stage",
        ai_ad_paths: "AD Decision Paths (OCD mindmap)",
        ai_local: "local rule-based analysis",
        ai_conf_high: "high", ai_conf_medium: "medium", ai_conf_low: "low",
        ai_level_CRITICAL: "CRITICAL", ai_level_HIGH: "HIGH", ai_level_MEDIUM: "MEDIUM",
        ai_level_LOW: "LOW", ai_level_INFO: "INFO",
        footer_brand: "SKADI v{VERSION} · Multi-Tool Vulnerability Scanner + AI",
        footer_generated: "Generated on", footer_at: "at",
        pdf_btn: "PDF", pdf_exporting: "Exporting...",
    }}
}};

function setLanguage(lang) {{
    document.documentElement.lang = lang;
    localStorage.setItem('skadi_lang', lang);
    document.querySelectorAll('.lang-btn').forEach(b => b.classList.toggle('active', b.dataset.lang === lang));
    document.querySelectorAll('[data-i18n]').forEach(el => {{
        const key = el.dataset.i18n;
        const d = i18n[lang];
        if (d && d[key]) el.textContent = d[key];
    }});
}}

function setTheme(theme) {{
    document.documentElement.dataset.theme = theme;
    localStorage.setItem('skadi_theme', theme);
    document.querySelectorAll('.theme-btn').forEach(b => b.classList.toggle('active', b.dataset.theme === theme));
    document.getElementById('bgDark').style.opacity = theme === 'dark' ? '1' : '0';
    document.getElementById('bgLight').style.opacity = theme === 'dark' ? '0' : '1';
}}

async function exportPDF() {{
    const btn = document.querySelector('.btn-pdf');
    const orig = btn.innerHTML;
    btn.innerHTML = '<i data-lucide="loader" style="animation:spin 1s linear infinite"></i> ' +
        (i18n[document.documentElement.lang] || i18n.es).pdf_exporting;
    if (typeof lucide !== 'undefined') lucide.createIcons();
    try {{
        if (typeof html2canvas === 'undefined' || typeof window.jspdf === 'undefined') {{
            throw new Error('librerías no disponibles');
        }}
        const element = document.querySelector('.container');
        const canvas = await html2canvas(element, {{
            scale: 2, useCORS: true,
            backgroundColor: getComputedStyle(document.body).getPropertyValue('--bg-body').trim() || '#08080f',
            logging: false, windowWidth: 1200,
        }});
        const imgData = canvas.toDataURL('image/png');
        const {{ jsPDF }} = window.jspdf;
        const pdf = new jsPDF('p', 'mm', 'a4');
        const pw = 210;
        const ph = (canvas.height * pw) / canvas.width;
        pdf.addImage(imgData, 'PNG', 0, 0, pw, ph);
        pdf.save('skadi_{esc(self.target)}_report.pdf');
    }} catch (e) {{
        window.print();
    }}
    btn.innerHTML = orig;
    if (typeof lucide !== 'undefined') lucide.createIcons();
}}

document.addEventListener('DOMContentLoaded', () => {{
    setLanguage(localStorage.getItem('skadi_lang') || 'es');
    setTheme(localStorage.getItem('skadi_theme') || 'dark');
    if (typeof lucide !== 'undefined') lucide.createIcons();
    const vf = {vulns_found};
    const el = document.querySelector('.hero-status [data-i18n]');
    if (el) {{
        const lang = document.documentElement.lang;
        const key = vf === 0 ? 'hero_status_0' : (vf === 1 ? 'hero_status_1' : 'hero_status_2');
        el.dataset.i18n = key;
        const d = i18n[lang];
        if (d && d[key]) el.textContent = d[key];
    }}
}});
</script>
</body>
</html>'''
        return html

    # ─────────────────────────────────────────────────────────
    # Generador de reportes
    # ─────────────────────────────────────────────────────────
    def generate(self):
        report_files = []
        if isinstance(self.args.format, list):
            formats = self.args.format
        else:
            formats = ['txt', 'json', 'html'] if self.args.format == 'all' else [self.args.format]
        base_name = f"skadi_{self.target}_{datetime.now().strftime('%Y%m%d_%H%M%S')}"
        for fmt in formats:
            if fmt == 'txt':
                content = self.generate_summary_text()
                filepath = os.path.join(self.output_dir, f"{base_name}.txt")
                with open(filepath, 'w', encoding='utf-8') as f:
                    f.write(content)
                report_files.append(filepath)
            elif fmt == 'json':
                filepath = os.path.join(self.output_dir, f"{base_name}.json")
                with open(filepath, 'w', encoding='utf-8') as f:
                    json.dump(self.results, f, indent=2, default=str)
                report_files.append(filepath)
            elif fmt == 'html':
                content = self.generate_html()
                filepath = os.path.join(self.output_dir, f"{base_name}.html")
                with open(filepath, 'w', encoding='utf-8') as f:
                    f.write(content)
                report_files.append(filepath)
        return report_files
