"""Scan orchestration and conservative findings."""
import time
import dns.resolver as dns_resolver
from . import dns, http, fingerprints


def scan(host: str, options: dict, fps: list) -> dict:
    if options['delay']: time.sleep(options['delay'])
    observation = {'records': {}, 'chain': [], 'observation': 'DNS checks disabled', 'queries': []}
    errors = []
    if options['dns']:
        resolver = dns_resolver.Resolver()
        if options['dns_servers']: resolver.nameservers = options['dns_servers']
        resolver.timeout = resolver.lifetime = options['dns_timeout']
        observation = dns.analyze(host, resolver, options['max_depth'], options['max_dns_queries'], options['dns_extra'], options.get('_budget'))
        errors.extend(f"{kind}: {value.get('error') or value['rcode']}" for kind, value in observation['records'].items() if value.get('error') or value['rcode'] in ('SERVFAIL', 'REFUSED', 'NOTIMP'))
        if observation['observation'] and ('inconclusive' in observation['observation'] or 'loop' in observation['observation']): errors.append(observation['observation'])
    responses = []
    if options['http']:
        remaining = options['max_http_requests']
        for scheme in options['schemes']:
            if remaining <= 0:
                responses.append({'scheme': scheme, 'error': 'HTTP request limit reached', 'error_type': 'limit'})
                continue
            if options['delay']: time.sleep(options['delay'])
            responses.append(http.fetch(host, scheme, options['scope'], options['http_timeout'], options['retries'], options['redirects'], options['max_redirects'], options['body_limit'], allow_private=options['allow_private'], user_agent=options['user_agent'], method=options['method'], max_requests=remaining, budget=options.get('_budget')))
            remaining -= responses[-1].get('requests', 0)
    matches = fingerprints.match(fps, observation, responses)
    record = '; '.join(f"{x['from']} CNAME {x['target']}" for x in observation['chain'])
    findings = [{'category': 'service-error fingerprint', 'reason': 'Fingerprint conditions matched; manual verification required', 'provider': m['provider'], 'fingerprint': m['id'], 'evidence': [e[:options['evidence_limit']] for e in m['evidence']] if not options['redact_evidence'] else [], 'confidence': m['confidence'], 'confidence_basis': 'DNS and HTTP conditions' if m['confidence'] == 'medium' else 'single evidence source', 'dns_record': record} for m in matches]
    if observation['chain'] and observation['observation'] in ('CNAME target returned NXDOMAIN', 'CNAME target has no A or AAAA records'):
        findings.append({'category': 'dangling CNAME observation', 'reason': observation['observation'] + '; DNS-only observation', 'confidence': 'low', 'confidence_basis': 'DNS only', 'evidence': [] if options['redact_evidence'] else [observation['observation'][:options['evidence_limit']]], 'dns_record': record})
    errors.extend(f"{r['scheme']}: {r['error']}" for r in responses if 'error' in r)
    errors.extend(f"{r['scheme']}: {r['body_error']}" for r in responses if 'body_error' in r)
    safe_http = [{k: v for k, v in r.items() if k not in ('body', 'headers')} for r in responses]
    return {'hostname': host, 'dns': observation, 'http': safe_http, 'findings': findings, 'errors': errors,
            'interpretation': 'Potential issues require manual verification; absence of a finding is inconclusive.'}
