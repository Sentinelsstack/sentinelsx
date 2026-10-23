"""HTML report generation for SentinelsX.

:func:`generate_html` renders a single self-contained HTML file from the
normalized report data using a Jinja2 template. The output includes a summary
dashboard, a severity pie chart (Chart.js via CDN) and detailed tables for
findings and hardening checks.

The template is rendered with **autoescape enabled**: scan output (banners,
titles, evidence) is attacker-controlled data and must never become markup in
a report that is sent to a client.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

from jinja2 import Template

from ._data import normalize

#: Severity colours used by the HTML badges and charts.
SEVERITY_COLOURS = {
    "info": "#64748b",
    "low": "#22c55e",
    "medium": "#eab308",
    "high": "#f97316",
    "critical": "#ef4444",
}

#: Autoescaping is mandatory here: the report embeds data collected from
#: scanned hosts (service banners, page titles, evidence strings).
_TEMPLATE = Template(r"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>{{ report.meta.title }} - {{ report.meta.target }}</title>
<script src="https://cdn.jsdelivr.net/npm/chart.js@4.4.1/dist/chart.umd.min.js" integrity="sha384-9nhczxUqK87bcKHh20fSQcTGD4qq5GhayNYSYWqwBkINBhOfQLg/P5HG5lF1urn4" crossorigin="anonymous" referrerpolicy="no-referrer"></script>
<script src="https://cdn.jsdelivr.net/npm/mermaid@10.9.1/dist/mermaid.min.js" integrity="sha384-WmdflGW9aGfoBdHc4rRyWzYuAjEmDwMdGdiPNacbwfGKxBW/SO6guzuQ76qjnSlr" crossorigin="anonymous" referrerpolicy="no-referrer"></script>
<style>
  :root { color-scheme: light dark; }
  * { box-sizing: border-box; }
  body { font-family: system-ui, -apple-system, "Segoe UI", sans-serif; margin: 0; background: #f1f5f9; color: #0f172a; }
  .container { max-width: 1000px; margin: 0 auto; padding: 24px; }
  header { background: #0f172a; color: #fff; padding: 24px; border-radius: 12px; margin-bottom: 24px; }
  header h1 { margin: 0 0 4px; font-size: 22px; }
  header .meta { opacity: .8; font-size: 13px; }
  .card { background: #fff; border-radius: 12px; padding: 20px; margin-bottom: 20px; box-shadow: 0 1px 3px rgba(0,0,0,.1); }
  h2 { margin-top: 0; font-size: 16px; border-bottom: 2px solid #e2e8f0; padding-bottom: 8px; }
  table { width: 100%; border-collapse: collapse; font-size: 13px; }
  th, td { text-align: left; padding: 8px 10px; border-bottom: 1px solid #e2e8f0; }
  th { background: #f8fafc; }
  .badge { display: inline-block; padding: 2px 10px; border-radius: 999px; color: #fff; font-size: 12px; font-weight: 600; }
  .grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(160px, 1fr)); gap: 12px; }
  .stat { text-align: center; background: #f8fafc; border-radius: 10px; padding: 14px; }
  .stat b { display: block; font-size: 26px; }
  .stat span { font-size: 12px; color: #475569; }
  .chart-wrap { max-width: 360px; margin: 0 auto; }
  code { background: #0f172a; color: #7dd3fc; padding: 2px 6px; border-radius: 4px; font-size: 12px; }
  .sev { font-weight: 600; }
</style>
</head>
<body>
<div class="container">
  <header>
    <h1>{{ report.meta.title }}</h1>
    <div class="meta">Target: <b>{{ report.meta.target }}</b> &middot; Generated: {{ report.meta.generated_at }} &middot; SentinelsX {{ report.meta.version }}</div>
  </header>

  <div class="card">
    <h2>Executive Summary</h2>
    <div class="grid">
      <div class="stat"><b>{{ report.summary.total }}</b><span>Total Findings</span></div>
      {% for sev in ['critical', 'high', 'medium', 'low', 'info'] %}
      <div class="stat"><b style="color: {{ colours[sev] }}">{{ report.summary.by_severity.get(sev, 0) }}</b><span>{{ sev|title }}</span></div>
      {% endfor %}
    </div>
  </div>

  {% set inv = report.get('inventory') %}
  {% if inv %}
  <div class="card">
    <h2>Asset Inventory &amp; Coverage</h2>
    <div class="grid">
      <div class="stat"><b>{{ inv.targets.total }}</b><span>Inventory Targets</span></div>
      <div class="stat"><b>{{ inv.coverage.percent_scanned }}%</b><span>Scanned</span></div>
      <div class="stat"><b>{{ inv.coverage.never_scanned_active }}</b><span>Active, Never Scanned</span></div>
      <div class="stat"><b>{{ inv.coverage.needs_scan }}</b><span>Need A Rescan</span></div>
      <div class="stat"><b>{{ inv.findings.open }}</b><span>Open Findings</span></div>
      <div class="stat"><b>{{ inv.findings.unknown_targets }}</b><span>Hosts Not In Inventory</span></div>
    </div>
    <p><small>Coverage counts assets with at least one recorded run. Freshness:
    {{ inv.coverage.freshness.fresh }} fresh (&le;7d),
    {{ inv.coverage.freshness.aging }} aging (&le;30d),
    {{ inv.coverage.freshness.stale }} stale (&gt;30d),
    {{ inv.coverage.freshness.never }} never scanned. Findings in this section
    cover the whole database, including hosts outside the report filters.</small></p>
    {% if inv.top_targets %}
    <table>
      <tr><th>Host</th><th>Criticality</th><th>Status</th><th>Open</th><th>Critical</th><th>High</th><th>Risk</th><th>Last Run</th></tr>
      {% for t in inv.top_targets %}
      <tr>
        <td>{{ t.host }}</td>
        <td>{{ (t.criticality or '-')|upper }}</td>
        <td>{{ t.status }}</td>
        <td>{{ t.open }}</td>
        <td>{{ t.critical }}</td>
        <td>{{ t.high }}</td>
        <td><b>{{ t.risk_score }}</b></td>
        <td><small>{{ (t.last_run_at or '-')[:19] }}</small></td>
      </tr>
      {% endfor %}
    </table>
    {% else %}
    <p>No inventory targets recorded.</p>
    {% endif %}
  </div>
  {% endif %}

  <div class="card">
    <h2>Severity Distribution</h2>
    <div class="chart-wrap"><canvas id="severityChart"></canvas></div>
  </div>

  {% if report.topology and report.topology.nodes %}
  <div class="card">
    <h2>Attack Surface Topology</h2>
    <pre class="mermaid">
{{ report.topology_mermaid }}
    </pre>
    <p><small>Graph rendered with mermaid; also available standalone via <code>sentinelsx topology</code> (mermaid/DOT/JSON).</small></p>
  </div>
  {% endif %}

  {% if report.scan.get('hosts') %}
  <div class="card">
    <h2>Scan Results</h2>
    {% for host in report.scan.hosts %}
    <h3>{{ host.address }}</h3>
    {% if host.os_guess %}<p>OS guess: {{ host.os_guess }}</p>{% endif %}
    <table>
      <tr><th>Port</th><th>State</th><th>Service</th><th>Banner</th></tr>
      {% for p in host.ports %}
      <tr>
        <td>{{ p.port }}</td>
        <td>{{ p.state }}</td>
        <td>{{ p.service or '' }}</td>
        <td><code>{{ (p.banner or '')[:80] }}</code></td>
      </tr>
      {% endfor %}
    </table>
    {% endfor %}
  </div>
  {% endif %}

  {% if report.findings %}
  <div class="card">
    <h2>Vulnerability Findings</h2>
    <table>
      <tr><th>Target</th><th>Port</th><th>Finding</th><th>Severity</th><th>CVSS</th><th>Confidence</th><th>Status</th><th>Remediation</th></tr>
      {% for f in report.findings %}
      <tr>
        <td>{{ f.target or '' }}</td>
        <td>{{ f.port if f.port else '' }}</td>
        <td>{{ f.title }}<br><small>{{ f.evidence }}</small></td>
        <td><span class="badge" style="background: {{ colours.get(f.severity, '#64748b') }}">{{ f.severity }}</span></td>
        <td>{% if f.cvss is not none %}{{ '%.1f' % f.cvss }}{% if f.cvss_source == 'estimated' %} *{% endif %}{% else %}-{% endif %}</td>
        <td>{{ f.confidence or '-' }}</td>
        <td>{{ f.status or 'new' }}</td>
        <td><small>{{ f.remediation }}</small></td>
      </tr>
      {% endfor %}
    </table>
    {% if report.findings | selectattr('cvss_source', 'equalto', 'estimated') | list %}
    <p><small>* estimated from the default CVSS v3.1 vector of the finding class (not a measurement).</small></p>
    {% endif %}
  </div>
  {% else %}
  <div class="card"><h2>Vulnerability Findings</h2><p>No findings recorded.</p></div>
  {% endif %}

  {% if report.hardening %}
  <div class="card">
    <h2>Hardening Checks</h2>
    <table>
      <tr><th>Check</th><th>Status</th><th>Finding</th><th>Recommendation</th></tr>
      {% for c in report.hardening %}
      <tr>
        <td>{{ c.check }}</td>
        <td>{{ c.status }}</td>
        <td>{{ c.finding }}</td>
        <td>{{ c.recommendation }}</td>
      </tr>
      {% endfor %}
    </table>
  </div>
  {% endif %}
</div>
<script>
const labels = ['critical', 'high', 'medium', 'low', 'info'];
const counts = [
  {{ report.summary.by_severity.get('critical', 0) }},
  {{ report.summary.by_severity.get('high', 0) }},
  {{ report.summary.by_severity.get('medium', 0) }},
  {{ report.summary.by_severity.get('low', 0) }},
  {{ report.summary.by_severity.get('info', 0) }},
];
const colours = ['#ef4444', '#f97316', '#eab308', '#22c55e', '#64748b'];
new Chart(document.getElementById('severityChart'), {
  type: 'pie',
  data: { labels, datasets: [{ data: counts, backgroundColor: colours }] },
  options: { plugins: { legend: { position: 'bottom' } } }
});
</script>
{% if report.topology and report.topology.nodes %}
<script>
  mermaid.initialize({ startOnLoad: true, theme: 'default' });
</script>
{% endif %}
</body>
</html>
""", autoescape=True)


def generate_html(data: Any, output_path: str | Path) -> str:
    """Render the normalized report data to a self-contained HTML file.

    Args:
        data: Report input (see :func:`sentinelsx.modules.reporting._data.normalize`).
        output_path: Destination ``.html`` path.

    Returns:
        The absolute path written.
    """
    report = normalize(data)
    html = _TEMPLATE.render(report=report, colours=SEVERITY_COLOURS)
    target = Path(output_path)
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(html, encoding="utf-8")
    return str(target)
