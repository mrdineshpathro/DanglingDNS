"""Versioned JSON, JSONL and spreadsheet-safe CSV, atomically written."""
import csv
import json
import html
import os
import tempfile
from pathlib import Path
from .review import findings as review_findings


def safe_csv(value):
    text = str(value)
    # Spreadsheet apps may interpret leading whitespace before formulas.
    if text.lstrip(' \t\r\n').startswith(('=', '+', '-', '@')) or text.startswith(('\t', '\r', '\n')):
        return "'" + text
    return text


def write_report(report: dict, path: str, fmt: str, overwrite=False) -> None:
    dest = Path(path)
    fd, temp = tempfile.mkstemp(prefix='.danglingdns-', dir=str(dest.parent), text=True)
    try:
        with os.fdopen(fd, 'w', encoding='utf-8', newline='') as f:
            if fmt == 'json':
                json.dump(report, f, indent=2, ensure_ascii=False); f.write('\n')
            elif fmt == 'jsonl':
                metadata = {k: v for k, v in report.items() if k not in ('results', 'skipped')}
                f.write(json.dumps({'type': 'summary', **metadata}, ensure_ascii=False) + '\n')
                for item in report['results']: f.write(json.dumps({'type': 'result', **item}, ensure_ascii=False) + '\n')
                for item in report['skipped']: f.write(json.dumps({'type': 'skipped', **item}, ensure_ascii=False) + '\n')
            elif fmt == 'html':
                def esc(value): return html.escape(str(value), quote=True)
                f.write('''<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src &apos;none&apos;; style-src &apos;unsafe-inline&apos;">
<title>DanglingDNS assessment report</title><style>
body{font:16px system-ui,sans-serif;max-width:72rem;margin:2rem auto;padding:0 1rem;color:#10243a}
table{border-collapse:collapse;width:100%}th,td{border:1px solid #667;padding:.5rem;text-align:left;vertical-align:top;overflow-wrap:anywhere}
th{background:#e8f1f7} .notice{border-left:5px solid #056b93;padding:.6rem} @media print{body{margin:0} table{font-size:10pt} tr{break-inside:avoid}}
</style></head><body><main><h1>DanglingDNS assessment report</h1>
<p class="notice">Potential findings require manual verification; confidence is not proof of exploitability. A resolved review label is user supplied, not a scanner guarantee.</p>''')
                f.write(f"<p>Tool version: {esc(report.get('tool_version', 'unknown'))}. Scan status: {'incomplete' if report.get('incomplete', False) else 'complete'}.</p>")
                f.write('<h2>Summary</h2><table><caption>Scan counts</caption><thead><tr><th scope="col">Metric</th><th scope="col">Count</th></tr></thead><tbody>')
                for key, value in report['counts'].items(): f.write(f'<tr><th scope="row">{esc(key)}</th><td>{esc(value)}</td></tr>')
                f.write('</tbody></table><h2>Potential finding details</h2>')
                review_map = report.get('reviews', {}).get('entries', {})
                for ident, hostname, finding in review_findings(report):
                    f.write(f"<section><h3>{esc(hostname)}</h3><dl>")
                    for field in ('category', 'reason', 'confidence', 'confidence_basis', 'provider', 'fingerprint', 'dns_record', 'evidence'):
                        if field in finding: f.write(f'<dt>{esc(field)}</dt><dd>{esc(finding[field])}</dd>')
                    f.write('</dl>')
                    if ident in review_map:
                        entry = review_map[ident]
                        f.write(f"<p>User review: {esc(entry.get('label', ''))}; last changed: {esc(entry.get('changed_at', ''))}</p>")
                        if 'note' in entry: f.write(f"<p>Review note: {esc(entry['note'])}</p>")
                    f.write('</section>')
                f.write(f"<h2>Guidance</h2><p>{esc(report.get('guidance', ''))}</p></main></body></html>\n")
            elif fmt == 'markdown':
                def esc(value):
                    return html.escape(''.join(c if c.isprintable() else ' ' for c in str(value))).replace('|', '&#124;').replace('[', '&#91;').replace(']', '&#93;')
                f.write('# DanglingDNS assessment report\n\n')
                f.write('**Potential findings require manual verification; they are not proof of exploitability.**\n\n')
                f.write('## Summary\n\n')
                for key, value in report['counts'].items(): f.write(f'- {esc(key)}: {esc(value)}\n')
                f.write('\n## Potential findings\n\n| Hostname | Category | Confidence | Reason |\n| --- | --- | --- | --- |\n')
                for result in report['results']:
                    for finding in result.get('findings', []):
                        f.write(f"| {esc(result['hostname'])} | {esc(finding.get('category', ''))} | {esc(finding['confidence'])} | {esc(finding['reason'])} |\n")
                f.write('\n' + esc(report.get('guidance', '')) + '\n')
            else:
                fields = ['hostname', 'type', 'reason', 'provider', 'confidence', 'fingerprint', 'evidence', 'dns_record', 'start_time', 'end_time', 'duration_seconds', 'scanned', 'findings', 'errors', 'skipped']
                writer = csv.DictWriter(f, fieldnames=fields); writer.writeheader()
                metadata = {k: report[k] for k in ('start_time', 'end_time', 'duration_seconds')}; metadata.update({k: report['counts'][k] for k in ('scanned', 'findings', 'errors', 'skipped')})
                def row(**values): writer.writerow({k: safe_csv(v) for k, v in dict(metadata, **values).items()})
                row(type='summary', reason='Potential findings require manual verification; not proof of exploitability.')
                for result in report['results']:
                    for finding in result.get('findings', []):
                        row(hostname=result['hostname'], type='potential finding', reason=finding['reason'], provider=finding.get('provider', ''), confidence=finding['confidence'], fingerprint=finding.get('fingerprint', ''), evidence='; '.join(finding.get('evidence', [])), dns_record=finding.get('dns_record', ''))
                    for error in result.get('errors', []): row(hostname=result['hostname'], type='error', reason=error)
                    if not result.get('findings') and not result.get('errors'): row(hostname=result['hostname'], type='inconclusive', reason='No potential finding observed')
                for item in report['skipped']: row(hostname=item['target'], type='skipped', reason=item['reason'])
        if overwrite: os.replace(temp, dest)
        else:
            os.link(temp, dest)  # atomic no-clobber on the same filesystem
            os.unlink(temp)
    finally:
        if os.path.exists(temp): os.unlink(temp)
