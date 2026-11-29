import json
import pytest
import dns.resolver as resolver_module
from danglingdns.targets import normalize, in_scope
from danglingdns import dns, fingerprints
from danglingdns.report import write_report
from danglingdns.cli import main, configuration, parser


def test_targets():
    assert normalize('BÜCHER.Example.') == 'xn--bcher-kva.example'
    for value in ('https://example.com', 'bad..example', '-x.example', '*.example'):
        with pytest.raises(ValueError): normalize(value)
    assert in_scope('a.example.com', ['example.com'])
    assert not in_scope('badexample.com', ['example.com'])


def test_dns_responses():
    class R:
        def resolve(self, host, kind, **kwargs): raise resolver_module.NXDOMAIN
    assert dns.query(R(), 'x.example', 'A')['rcode'] == 'NXDOMAIN'
    class F:
        def resolve(self, host, kind, **kwargs): raise resolver_module.NoNameservers('SERVFAIL')
    assert dns.query(F(), 'x.example', 'A')['rcode'] == 'SERVFAIL'


def test_loop(monkeypatch):
    def fake(resolver, host, kind):
        records = [({'a.example': 'b.example', 'b.example': 'a.example'})[host]] if kind == 'CNAME' else []
        return {'rcode': 'NOERROR', 'records': records, 'ttl': 60}
    monkeypatch.setattr(dns, 'query', fake)
    out = dns.analyze('a.example', None, 4)
    assert out['observation'] == 'CNAME loop detected'
    assert len(out['chain']) == 2


def test_fingerprints(tmp_path):
    path = tmp_path / 'fp.json'
    path.write_text(json.dumps([{'id': 'x', 'provider': 'Example', 'conditions': {'dns_suffix': 'service.example', 'status': 404, 'body_contains': 'missing', 'headers': {'server': 'demo'}}}]))
    rules = fingerprints.load(str(path))
    dnsdata = {'chain': [{'target': 'a.service.example'}]}
    result = fingerprints.match(rules, dnsdata, [{'status': 404, 'body': 'Missing', 'headers': {'Server': 'Demo'}}])
    assert result[0]['confidence'] == 'medium'
    assert not fingerprints.match(rules, dnsdata, [{'status': 200, 'body': 'Missing', 'headers': {'Server': 'Demo'}}])
    rules[0]['conditions'] = {'dns_suffix': 'service.example'}
    assert fingerprints.match(rules, dnsdata, [])[0]['confidence'] == 'low'
    rules[0]['illustrative'] = True
    assert not fingerprints.match(rules, dnsdata, [])
    path.write_text('[{"id":"x"}]')
    with pytest.raises(ValueError): fingerprints.load(str(path))


def test_reports(tmp_path):
    report = {'report_version':'1.0', 'start_time':'a', 'end_time':'b', 'duration_seconds':1, 'counts':{'scanned':1,'findings':1,'errors':0,'skipped':0}, 'results':[{'hostname':'x.example','findings':[{'reason':'test','confidence':'low','evidence':['x']}], 'errors':[]}], 'skipped':[]}
    j, c = tmp_path / 'a.json', tmp_path / 'a.csv'
    write_report(report, str(j), 'json')
    write_report(report, str(c), 'csv')
    assert json.loads(j.read_text()) == report
    assert 'potential finding' in c.read_text() and 'x.example' in c.read_text()


def test_cli_scope_and_dedup(monkeypatch, tmp_path):
    calls = []
    def fake(host, options, fps):
        calls.append(host)
        return {'hostname':host, 'dns':{}, 'http':[], 'findings':[], 'errors':[]}
    monkeypatch.setattr('danglingdns.cli.scan', fake)
    targets = tmp_path / 'targets'
    targets.write_text('# comment\nA.Example.com\na.example.com\nother.com\n')
    out = tmp_path / 'report.json'
    assert main(['-f', str(targets), '--scope', 'example.com', '--no-banner', '-o', str(out)]) == 0
    assert calls == ['a.example.com']
    assert json.loads(out.read_text())['counts']['skipped'] == 1


def test_config_override(tmp_path):
    config = tmp_path / 'config.json'
    config.write_text('{"concurrency": 5, "http": true}')
    settings = configuration(parser().parse_args(['x.example', '--config', str(config), '--concurrency', '2', '--no-http']))
    assert settings['concurrency'] == 2 and not settings['http']


def test_http_redirect_scope_and_tls(monkeypatch):
    import ssl
    from danglingdns import http
    calls = []
    def request(url, *args):
        calls.append(url)
        return {'status': 302, 'headers': {'Location': 'https://evil.test/'}, 'body': ''}
    monkeypatch.setattr(http, 'request_once', request)
    result = http.fetch('app.example.com', 'http', ['example.com'], 1, 0, True, 2, 100)
    assert result['error_type'] == 'redirect' and len(calls) == 1
    def tls(*args): raise ssl.SSLError('secret')
    monkeypatch.setattr(http, 'request_once', tls)
    result = http.fetch('app.example.com', 'https', [], 1, 0, False, 2, 100)
    assert result['error_type'] == 'tls' and 'secret' not in result['error']


def test_address_filter_and_retry(monkeypatch):
    import socket
    from danglingdns import http
    monkeypatch.setattr(socket, 'getaddrinfo', lambda *a, **k: [(socket.AF_INET, socket.SOCK_STREAM, 6, '', ('127.0.0.1', 80))])
    with pytest.raises(ValueError): http.addresses('x.example', 80, False)
    assert http.addresses('x.example', 80, True)
    attempts = []
    def request(*args):
        attempts.append(args[0])
        if len(attempts) == 1: raise TimeoutError()
        return {'status': 200, 'headers': {}, 'body': '', 'body_truncated': False}
    monkeypatch.setattr(http, 'request_once', request)
    result = http.fetch('x.example', 'http', [], 1, 1, False, 0, 2)
    assert result['status'] == 200 and len(attempts) == 2


def test_redirect_revalidated(monkeypatch):
    from danglingdns import http
    calls = []
    def req(url, *args):
        calls.append(url)
        if len(calls) == 1: return {'status': 302, 'headers': {'Location': 'https://b.example.com/'}, 'body': ''}
        raise ValueError('blocked')
    monkeypatch.setattr(http, 'request_once', req)
    result = http.fetch('a.example.com', 'https', ['example.com'], 1, 0, True, 2, 10)
    assert result['error_type'] == 'address' and len(calls) == 2


def test_csv_safety_and_atomic(tmp_path):
    from danglingdns.report import safe_csv
    assert safe_csv(' =cmd') == "' =cmd"
    report = {'start_time':'a','end_time':'b','duration_seconds':1,'counts':{'scanned':0,'findings':0,'errors':0,'skipped':1},'results':[], 'skipped':[{'target':'=HYPERLINK("x")','reason':'invalid'}]}
    path = tmp_path / 'a.csv'
    write_report(report, str(path), 'csv')
    assert "'=HYPERLINK" in path.read_text()
    with pytest.raises(FileExistsError): write_report(report, str(path), 'csv')


def test_dry_run_offline_and_bom(monkeypatch, tmp_path):
    def fail(*args): raise AssertionError('network called')
    monkeypatch.setattr('danglingdns.cli.scan', fail)
    file = tmp_path / 'targets'
    file.write_text('\ufeff# comment\nEXAMPLE.com.\nexample.com\n127.0.0.1\n', encoding='utf-8')
    saved = tmp_path / 'saved'
    assert main(['-f', str(file), '--dry-run', '--save-targets', str(saved), '--no-banner']) == 0
    assert saved.read_text() == 'example.com\n'


def test_fingerprint_version_and_disabled(tmp_path):
    p = tmp_path / 'f.json'
    p.write_text('{"schema_version":"2.0","fingerprints":[]}')
    with pytest.raises(ValueError): fingerprints.load(str(p))
    p.write_text(json.dumps({'schema_version':'1.0','fingerprints':[{'id':'x','provider':'p','enabled':False,'conditions':{'body_contains':'missing'}}]}))
    assert not fingerprints.match(fingerprints.load(str(p)), {'chain':[]}, [{'body':'missing'}])


def test_compare_reports(tmp_path, capsys):
    a, b = tmp_path / 'a.json', tmp_path / 'b.json'
    a.write_text('{"results": []}')
    b.write_text(json.dumps({'results':[{'hostname':'x.example','findings':[{'reason':'possible'}]}]}))
    assert main(['--compare', str(a), str(b)]) == 0
    assert 'not proof' in capsys.readouterr().out


def test_escape():
    from danglingdns.cli import escape
    assert '\x1b' not in escape('x\x1b[31m')


def test_redirect_requires_configured_scope(monkeypatch):
    from danglingdns import http
    monkeypatch.setattr(http, 'request_once', lambda *args: {'status': 302, 'headers': {'Location': '/next'}, 'body': ''})
    assert http.fetch('a.example', 'http', [], 1, 0, True, 2, 10)['error_type'] == 'redirect'
    assert main(['a.example', '--redirects']) == 2


def test_cname_dns_only_confidence(monkeypatch):
    from danglingdns import scanner
    from danglingdns.cli import DEFAULTS
    fake = {'records': {}, 'chain': [{'from': 'a.example', 'target': 'missing.example', 'ttl': 1}], 'observation': 'CNAME target returned NXDOMAIN'}
    monkeypatch.setattr(scanner.dns, 'analyze', lambda *args: fake)
    r = scanner.scan('a.example', dict(DEFAULTS), [])
    assert r['findings'][0]['category'] == 'dangling CNAME observation'
    assert r['findings'][0]['confidence'] == 'low'


def test_http_body_limit_and_compression(monkeypatch):
    import socket
    from danglingdns import http
    class Sock:
        def settimeout(self, timeout): pass
        def connect(self, address): pass
        def close(self): pass
    class Response:
        status = 200
        encoding = 'identity'
        def getheaders(self): return []
        def getheader(self, name, default): return self.encoding
        def read(self, amount):
            assert amount == 5
            return b'abcde'
    response = Response()
    class Connection:
        def __init__(self, *args, **kwargs): self.sock = None
        def request(self, *args, **kwargs): pass
        def getresponse(self): return response
        def close(self): self.sock.close()
    monkeypatch.setattr(http, 'addresses', lambda *args: [(socket.AF_INET, socket.SOCK_STREAM, 6, ('8.8.8.8', 80))])
    monkeypatch.setattr(http.socket, 'socket', lambda *args: Sock())
    monkeypatch.setattr(http.http.client, 'HTTPConnection', Connection)
    result = http.request_once('http://x.example/', 1, 4, False, 'test', 'GET')
    assert result['body'] == 'abcd' and result['body_truncated']
    response.encoding = 'gzip'
    result = http.request_once('http://x.example/', 1, 4, False, 'test', 'GET')
    assert result['body'] == '' and 'compressed' in result['body_error']
