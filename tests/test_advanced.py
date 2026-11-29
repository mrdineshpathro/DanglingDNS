"""Offline tests for added DNS, TLS/report, and fingerprint observations."""
import json
import dns.flags
import dns.message
import dns.rrset
from danglingdns import dns as dns_module, fingerprints
from danglingdns.cli import main
from danglingdns.comparison import compare
from danglingdns.metrics import summarize
from danglingdns.report import write_report


def test_dns_flags_and_extra_queries(monkeypatch):
    msg = dns.message.make_response(dns.message.make_query('host.example', 'A'))
    msg.flags |= dns.flags.AD | dns.flags.AA
    rr = dns.rrset.from_text('host.example', 30, 'IN', 'A', '192.0.2.1')
    msg.answer.append(rr)
    class Answer:
        response = msg
        rrset = rr
        def __iter__(self): return iter(rr)
    class Resolver:
        def resolve(self, *args, **kwargs): return Answer()
    out = dns_module.query(Resolver(), 'host.example', 'A')
    assert out['authenticated_data_flag'] and out['authoritative']
    assert out['rrsig_present_in_response'] is False
    assert out['transport'].startswith('unknown')
    requested = []
    def fake(resolver, host, kind):
        requested.append(kind)
        return {'records': [], 'rcode': 'NOERROR', 'ttl': None}
    monkeypatch.setattr(dns_module, 'query', fake)
    result = dns_module.analyze('host.example', None, 3, 10, ['SOA', 'CAA', 'MX', 'TXT'])
    assert requested[-4:] == ['SOA', 'CAA', 'MX', 'TXT']
    assert result['records']['SOA']['rcode'] == 'NOERROR'


def test_rules_status_set_absence_and_select(tmp_path, capsys):
    p = tmp_path / 'rules.json'
    rule = {'id': 'test', 'provider': 'example', 'author': 'reviewer', 'tags': ['test'],
            'conditions': {'statuses': [404, 503], 'headers': {'server': 'demo'}, 'headers_absent': ['x-bound']}}
    p.write_text(json.dumps([rule]))
    fps = fingerprints.load(str(p))
    data = {'chain': []}
    assert fingerprints.match(fps, data, [{'status': 404, 'headers': {'Server': 'DEMO'}}])
    assert not fingerprints.match(fps, data, [{'status': 404, 'headers': {'Server': 'demo', 'X-Bound': 'yes'}}])
    assert not fingerprints.match(fps, data, [{'status': 200, 'headers': {'Server': 'demo'}}])
    assert main(['--fingerprints', str(p), '--include-rules', 'test', '--fingerprint-summary']) == 0
    assert 'test' in capsys.readouterr().out
    assert main(['--fingerprints', str(p), '--include-rules', 'missing', '--validate-fingerprints']) == 2


def test_dns_comparison_and_metrics():
    def report(code, records):
        return {'report_version': '1.0', 'results': [{'hostname': 'x.example', 'dns': {'records': {'A': {'rcode': code, 'records': records}}}, 'findings': []}]}
    diff = compare(report('NXDOMAIN', []), report('NOERROR', ['192.0.2.1']))
    assert len(diff['dns_changes']) == 1 and 'not proof' in diff['disclaimer']
    assert not compare(report(None, []), report('NOERROR', []))['dns_changes']
    metrics = summarize([{'hostname':'a', 'dns': {'chain':[{'target':'service'}], 'queries':[{'duration_seconds':1}]}}, {'hostname':'b', 'dns': {'chain':[{'target':'service'}], 'queries':[{'duration_seconds':2}]}}])
    assert metrics['shared_cname_targets'][0]['hostnames'] == ['a', 'b']
    assert metrics['dns_query_latency_seconds']['p95'] == 2


def test_markdown_escapes_html_and_includes_disclaimer(tmp_path):
    report = {'counts': {'scanned': 1}, 'results': [{'hostname': '<evil>', 'findings': [{'reason': 'x|y', 'confidence': 'low'}]}], 'guidance': 'verify'}
    p = tmp_path / 'report.md'
    write_report(report, str(p), 'markdown')
    text = p.read_text()
    assert '&lt;evil&gt;' in text and 'x&#124;y' in text and 'not proof' in text


def test_tls_metadata(monkeypatch):
    from danglingdns import http
    import socket
    class Sock:
        def settimeout(self, timeout): pass
        def connect(self, address): pass
        def close(self): pass
        def getpeercert(self, binary_form=False):
            return b'certificate' if binary_form else {'subject': ((('commonName', 'host.example'),),), 'notAfter': 'Jan  1 00:00:00 2030 GMT'}
        def cipher(self): return ('cipher', 'TLSv1.3', 256)
        def version(self): return 'TLSv1.3'
    class Context:
        def wrap_socket(self, sock, server_hostname):
            assert server_hostname == 'host.example'
            return sock
    class Response:
        status = 200
        reason = 'OK'
        def getheaders(self): return []
        def getheader(self, name, default): return default
        def read(self, count): return b'hello'
    class Connection:
        def __init__(self, *args, **kwargs): self.sock = None
        def request(self, *args, **kwargs): pass
        def getresponse(self): return Response()
        def close(self): self.sock.close()
    monkeypatch.setattr(http, 'addresses', lambda *args: [(socket.AF_INET, socket.SOCK_STREAM, 6, ('8.8.8.8', 443))])
    monkeypatch.setattr(http.socket, 'socket', lambda *args: Sock())
    monkeypatch.setattr(http.ssl, 'create_default_context', lambda: Context())
    monkeypatch.setattr(http.http.client, 'HTTPConnection', Connection)
    result = http.request_once('https://host.example/', 1, 20, False, 'test', 'GET')
    assert result['tls_details']['version'] == 'TLSv1.3'
    assert len(result['tls_details']['certificate_sha256']) == 64
    assert result['body_bytes_inspected'] == 5


def test_transition_ipv6_blocked_by_default(monkeypatch):
    import socket
    from danglingdns import http
    monkeypatch.setattr(socket, 'getaddrinfo', lambda *args, **kwargs: [(socket.AF_INET6, socket.SOCK_STREAM, 6, '', ('64:ff9b::7f00:1', 80, 0, 0))])
    import pytest
    with pytest.raises(ValueError): http.addresses('x.example', 80, False)
    assert http.addresses('x.example', 80, True)


def test_multicast_blocked_even_with_private_opt_in(monkeypatch):
    import socket
    import pytest
    from danglingdns import http
    monkeypatch.setattr(socket, 'getaddrinfo', lambda *args, **kwargs: [(socket.AF_INET, socket.SOCK_STREAM, 6, '', ('224.0.0.1', 80))])
    with pytest.raises(ValueError): http.addresses('x.example', 80, True)
