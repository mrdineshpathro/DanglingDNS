"""Offline profile, review, HTML and diagnostics tests."""
import json
import pytest
from danglingdns.cli import main, parser, configuration
from danglingdns import review
from danglingdns.report import write_report


def sample():
    return {'report_version': '1.0', 'tool_version': '1.0.0', 'scan_id': 'test',
            'incomplete': False, 'counts': {'scanned': 1, 'findings': 1, 'errors': 0, 'skipped': 0},
            'start_time': 'a', 'end_time': 'b', 'duration_seconds': 0.1,
            'guidance': 'Verify independently', 'skipped': [],
            'results': [{'hostname': 'app.example', 'dns': {}, 'http': [], 'errors': [],
                         'findings': [{'reason': 'possible', 'category': 'test', 'confidence': 'low', 'evidence': ['example']}]}]}


def test_profiles_and_precedence(tmp_path):
    config = tmp_path / 'config.json'
    config.write_text(json.dumps({'profile':'https-only', 'http_timeout': 7, 'http': False}))
    o = configuration(parser().parse_args(['--config', str(config), '--http']))
    assert o['profile'] == 'https-only' and o['http'] and o['schemes'] == ['https'] and o['http_timeout'] == 7
    o = configuration(parser().parse_args(['--profile', 'dns-only']))
    assert not o['http'] and o['dns']
    o = configuration(parser().parse_args(['--profile', 'https-only', '--no-http']))
    assert not o['http']
    with pytest.raises(ValueError): configuration(parser().parse_args(['--profile', 'https-only', '--redirects']))


def test_profiles_offline_and_metadata(monkeypatch, tmp_path, capsys):
    def no_network(*args, **kwargs): raise AssertionError('network')
    monkeypatch.setattr('socket.getaddrinfo', no_network)
    assert main(['--profile', 'https-only', '--show-profile']) == 0
    assert json.loads(capsys.readouterr().out)['defaults']['schemes'] == ['https']
    seen = []
    def scan(host, options, fingerprints):
        seen.append(options)
        return {'hostname': host, 'dns': {}, 'http': [], 'findings': [], 'errors': []}
    monkeypatch.setattr('danglingdns.cli.scan', scan)
    path = tmp_path / 'out.json'
    assert main(['x.example', '--profile', 'dns-only', '--no-banner', '-o', str(path)]) == 0
    assert not seen[0]['http'] and json.loads(path.read_text())['profile'] == 'dns-only'


def test_review_storage_export_and_incompatibility(tmp_path):
    report_path, sidecar = tmp_path / 'report.json', tmp_path / 'reviews.json'
    initial = sample()
    report_path.write_text(json.dumps(initial))
    original_bytes = report_path.read_bytes()
    ident = next(review.findings(initial))[0]
    review.update(str(report_path), str(sidecar), ident, 'resolved', 'confirmed by owner')
    stored = json.loads(sidecar.read_text())
    assert stored['reviews'][ident]['changed_at'] and sidecar.stat().st_mode & 0o077 == 0
    exported = review.export(str(report_path), str(sidecar))
    assert exported['results'] == initial['results'] and exported['reviews']['entries'][ident]['note'] == 'confirmed by owner'
    assert 'note' not in review.export(str(report_path), str(sidecar), True)['reviews']['entries'][ident]
    assert report_path.read_bytes() == original_bytes
    report_path.write_text(json.dumps(initial, indent=2))
    with pytest.raises(ValueError, match='incompatible'): review.export(str(report_path), str(sidecar))


def test_review_cli_and_export(tmp_path, capsys):
    report_path, sidecar, out = (tmp_path / x for x in ('report.json', 'reviews.json', 'export.json'))
    initial = sample()
    report_path.write_text(json.dumps(initial))
    assert main(['--review-list', str(report_path)]) == 0
    ident = json.loads(capsys.readouterr().out)[0]['id']
    assert main(['--review-add', str(report_path), '--review-file', str(sidecar), '--review-id', ident, '--review-label', 'needs review', '--review-note', 'local']) == 0
    assert main(['--review-export', str(report_path), '--review-file', str(sidecar), '--omit-review-notes', '-o', str(out)]) == 0
    exported = json.loads(out.read_text())
    assert exported['results'] == initial['results']
    assert exported['reviews']['entries'][ident]['label'] == 'needs review'
    assert 'note' not in exported['reviews']['entries'][ident]
    assert main(['--review-export', str(report_path), '--review-file', str(sidecar), '-o', str(report_path), '--overwrite']) == 2


def test_html_escaping_and_no_external_content(tmp_path):
    report = sample()
    report['results'][0]['hostname'] = '<img src=x onerror=alert(1)>'
    report['results'][0]['findings'][0]['reason'] = '</dd><script>alert("x")</script>'
    ident = next(review.findings(report))[0]
    report['reviews'] = {'entries': {ident: {'label': 'resolved', 'note': '<svg onload=alert(1)>', 'changed_at': 'now'}}}
    output = tmp_path / 'out.html'
    write_report(report, str(output), 'html')
    text = output.read_text()
    assert '<script>' not in text and '<img' not in text and '<svg' not in text
    assert '&lt;script&gt;' in text and '&lt;svg' in text
    assert 'http://' not in text and 'https://' not in text
    assert '<caption>' in text and '@media print' in text and 'user supplied' in text


def test_env_and_fingerprint_listing_offline(monkeypatch, tmp_path, capsys):
    def fail(*args, **kwargs): raise AssertionError('network')
    monkeypatch.setattr('socket.getaddrinfo', fail)
    path = tmp_path / 'out.json'
    assert main(['--env-check', '-o', str(path)]) == 0
    status = json.loads(capsys.readouterr().out)
    assert status['output_directory']['writable'] and not path.exists()
    assert main(['--fingerprint-summary', '--fingerprint-status', 'illustrative', '--fingerprint-provider', 'illustrative']) == 0
    listing = json.loads(capsys.readouterr().out)
    assert listing[0]['sources'] == [] and listing[0]['last_reviewed']
    assert main(['--env-check', '-o', str(tmp_path / 'missing' / 'out.json')]) == 2


def test_missing_dependency_reports_offline(monkeypatch, capsys):
    from danglingdns import environment
    from importlib import metadata
    def missing(name): raise metadata.PackageNotFoundError(name)
    monkeypatch.setattr(environment.metadata, 'version', missing)
    monkeypatch.setattr(environment.importlib.util, 'find_spec', lambda name: None)
    assert main(['--env-check']) == 2
    assert not json.loads(capsys.readouterr().out)['dependencies']['dnspython']['available']


def test_profiles_actual_scanner_schemes(monkeypatch):
    from danglingdns import scanner
    calls = []
    def fetch(host, scheme, *args, **kwargs):
        calls.append(scheme)
        return {'scheme': scheme, 'status': 200, 'headers': {}, 'body': '', 'requests': 1}
    monkeypatch.setattr(scanner.http, 'fetch', fetch)
    options = configuration(parser().parse_args(['--profile', 'https-only', '--no-dns']))
    scanner.scan('app.example', options, [])
    assert calls == ['https']
    calls.clear()
    options = configuration(parser().parse_args(['--profile', 'dns-only', '--no-dns']))
    scanner.scan('app.example', options, [])
    assert not calls


def test_review_html_export_note_controls(tmp_path):
    report_path = tmp_path / 'report.json'
    report = sample()
    report_path.write_text(json.dumps(report))
    sidecar = tmp_path / 'reviews.json'
    ident = next(review.findings(report))[0]
    review.update(str(report_path), str(sidecar), ident, 'resolved', 'private review note')
    output = tmp_path / 'reviewed.html'
    assert main(['--review-export', str(report_path), '--review-file', str(sidecar), '--format', 'html', '-o', str(output)]) == 0
    assert 'private review note' in output.read_text()
    other = tmp_path / 'no-notes.html'
    assert main(['--review-export', str(report_path), '--review-file', str(sidecar), '--format', 'html', '--omit-review-notes', '-o', str(other)]) == 0
    assert 'private review note' not in other.read_text() and 'resolved' in other.read_text()
