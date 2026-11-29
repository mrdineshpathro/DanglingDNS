import json
from datetime import datetime, timedelta, timezone
import pytest
from danglingdns.cli import main
from danglingdns import dns


def test_plan_and_dry_run_are_offline(monkeypatch, capsys):
    def fail(*args, **kwargs): raise AssertionError('unexpected network')
    monkeypatch.setattr('socket.getaddrinfo', fail)
    monkeypatch.setattr('dns.resolver.Resolver.resolve', fail)
    assert main(['x.example', '--plan', '--http', '--max-requests', '3', '--no-banner']) == 0
    assert 'Maximum logical DNS calls' in capsys.readouterr().out
    assert main(['x.example', '--dry-run', '--no-banner']) == 0


def test_global_budget_marks_partial_and_skipped(monkeypatch, tmp_path):
    queries = []
    def query(resolver, host, kind):
        queries.append((host, kind))
        return {'type': kind, 'rcode': 'NOERROR', 'records': [], 'ttl': 60}
    monkeypatch.setattr(dns, 'query', query)
    output = tmp_path / 'report.json'
    code = main(['a.example', 'b.example', '--max-requests', '2', '--concurrency', '1', '--no-banner', '-o', str(output)])
    report = json.loads(output.read_text())
    assert code == 3 and len(queries) == 2
    assert report['request_budget']['used'] == 2 and report['incomplete']
    assert report['results'][0]['partial']
    assert any('budget' in item['reason'] for item in report['skipped'])


def test_resume_and_scope_and_expiration(monkeypatch, tmp_path):
    calls = []
    def fake(host, options, fps):
        calls.append(host)
        return {'hostname': host, 'dns': {}, 'http': [], 'findings': [], 'errors': []}
    monkeypatch.setattr('danglingdns.cli.scan', fake)
    path = tmp_path / 'checkpoint.json'
    assert main(['a.example', 'b.example', '--scope', 'example', '--checkpoint', str(path), '--no-banner']) == 0
    assert set(calls) == {'a.example', 'b.example'}
    calls.clear()
    report = tmp_path / 'report.json'
    assert main(['a.example', '--scope', 'example', '--resume', str(path), '--no-banner', '-o', str(report)]) == 0
    assert not calls
    assert json.loads(report.read_text())['results'][0]['observation_origin'] == 'resumed'
    assert main(['a.example', '--scope', 'a.example', '--resume', str(path), '--no-banner']) == 2
    assert not calls
    checkpoint = json.loads(path.read_text())
    checkpoint['results']['a.example']['observed_at'] = (datetime.now(timezone.utc) - timedelta(days=2)).isoformat()
    path.write_text(json.dumps(checkpoint))
    assert main(['a.example', '--scope', 'example', '--resume', str(path), '--no-banner']) == 0
    assert calls == ['a.example']


def test_audit_excludes_bodies_and_records_redirect(monkeypatch, tmp_path):
    def fake(host, options, fps):
        return {'hostname': host, 'dns': {}, 'http': [{'error_type': 'redirect', 'error': 'redirect blocked'}], 'findings': [], 'errors': ['redirect blocked']}
    monkeypatch.setattr('danglingdns.cli.scan', fake)
    log = tmp_path / 'audit.jsonl'
    assert main(['a.example', '--audit-log', str(log), '--audit-verbosity', 'verbose', '--no-banner']) == 3
    events = [json.loads(line) for line in log.read_text().splitlines()]
    assert {x['event'] for x in events} >= {'scan_start', 'redirect_blocked', 'scan_end'}
    assert 'body' not in log.read_text().lower()
    assert log.stat().st_mode & 0o077 == 0


def test_checkpoint_rejects_changed_fingerprint_and_bodies(monkeypatch, tmp_path):
    monkeypatch.setattr('danglingdns.cli.scan', lambda host, options, fps: {'hostname': host, 'dns': {}, 'http': [], 'findings': [], 'errors': []})
    path = tmp_path / 'checkpoint.json'
    fp = tmp_path / 'fp.json'
    fp.write_text('[]')
    assert main(['a.example', '--fingerprints', str(fp), '--checkpoint', str(path), '--no-banner']) == 0
    fp.write_text('[ ]')
    assert main(['a.example', '--fingerprints', str(fp), '--resume', str(path), '--no-banner']) == 2
    fp.write_text('[]')
    data = json.loads(path.read_text())
    data['results']['a.example']['result']['http'] = [{'body': 'sensitive'}]
    path.write_text(json.dumps(data))
    assert main(['a.example', '--fingerprints', str(fp), '--resume', str(path), '--no-banner']) == 2


def test_ascii_and_confirmation(monkeypatch, capsys):
    assert main(['é.example', '--ascii', '--dry-run']) == 0
    captured = capsys.readouterr()
    assert captured.out.isascii() and captured.err.isascii()
    monkeypatch.setattr('danglingdns.cli.scan', lambda *a: pytest.fail('network started'))
    assert main(['a.example', '--confirm', '--no-banner']) == 2


def test_interrupted_checkpoint_then_resume(monkeypatch, tmp_path):
    calls = []
    def first(host, options, fps):
        calls.append(host)
        if host == 'b.example': raise KeyboardInterrupt()
        return {'hostname': host, 'dns': {}, 'http': [], 'findings': [], 'errors': []}
    monkeypatch.setattr('danglingdns.cli.scan', first)
    path = tmp_path / 'checkpoint.json'
    report = tmp_path / 'interrupted.json'
    assert main(['a.example', 'b.example', '--concurrency', '1', '--checkpoint', str(path), '-o', str(report), '--no-banner']) == 130
    assert json.loads(report.read_text())['incomplete'] is True
    assert 'a.example' in json.loads(path.read_text())['results']
    calls.clear()
    def second(host, options, fps):
        calls.append(host)
        return {'hostname': host, 'dns': {}, 'http': [], 'findings': [], 'errors': []}
    monkeypatch.setattr('danglingdns.cli.scan', second)
    assert main(['a.example', 'b.example', '--resume', str(path), '--concurrency', '1', '--no-banner']) == 0
    assert calls == ['b.example']


def test_http_budget_and_no_second_send(monkeypatch):
    import socket
    from danglingdns import http
    from danglingdns.budget import Budget
    original_request_once = http.request_once
    attempts = []
    def request(url, *args):
        attempts.append(url)
        raise TimeoutError('timeout')
    monkeypatch.setattr(http, 'request_once', request)
    budget = Budget(2)
    result = http.fetch('a.example', 'http', [], 1, 5, False, 0, 10, budget=budget)
    assert len(attempts) == 2 and result['error_type'] == 'budget' and budget.used == 2
    # Once a request may have been sent, request_once must not try another IP.
    candidates = [(socket.AF_INET, socket.SOCK_STREAM, 6, ('8.8.8.8', 80)),
                  (socket.AF_INET, socket.SOCK_STREAM, 6, ('1.1.1.1', 80))]
    sockets = []
    class Sock:
        def __init__(self): sockets.append(self)
        def settimeout(self, value): pass
        def connect(self, addr): pass
        def close(self): pass
    class Connection:
        def __init__(self, *args, **kwargs): self.sock = None
        def request(self, *args, **kwargs): raise TimeoutError('after send')
        def close(self): self.sock.close()
    monkeypatch.setattr(http, 'request_once', original_request_once)
    monkeypatch.setattr(http, 'addresses', lambda *args: candidates)
    monkeypatch.setattr(http.socket, 'socket', lambda *args: Sock())
    monkeypatch.setattr(http.http.client, 'HTTPConnection', Connection)
    with pytest.raises(TimeoutError): http.request_once('http://a.example/', 1, 10, False, 'test', 'GET')
    assert len(sockets) == 1


def test_scan_id_and_explicit_yes(monkeypatch, tmp_path):
    monkeypatch.setattr('danglingdns.cli.scan', lambda h, o, f: {'hostname': h, 'dns': {}, 'http': [], 'findings': [], 'errors': []})
    out = tmp_path / 'report.json'
    assert main(['a.example', '--scan-id', 'engagement_01', '--confirm', '--yes', '--no-banner', '-o', str(out)]) == 0
    assert json.loads(out.read_text())['scan_id'] == 'engagement_01'
    assert main(['a.example', '--scan-id', '../bad', '--dry-run', '--no-banner']) == 2
