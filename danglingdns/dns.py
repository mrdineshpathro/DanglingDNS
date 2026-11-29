"""Bounded, timestamped DNS observations."""
import time
from datetime import datetime, timezone
import dns.exception
import dns.flags
import dns.resolver
import dns.rcode
import dns.rdatatype


def query(resolver, host: str, kind: str) -> dict:
    started = time.monotonic()
    timestamp = datetime.now(timezone.utc).isoformat()
    result = {'type': kind, 'name': host, 'timestamp': timestamp, 'authoritative': None,
              'records': [], 'ttl': None}
    try:
        answer = resolver.resolve(host, kind, raise_on_no_answer=False)
        result['rcode'] = dns.rcode.to_text(answer.response.rcode())
        result['authoritative'] = bool(answer.response.flags & dns.flags.AA)
        result['authenticated_data_flag'] = bool(answer.response.flags & dns.flags.AD)
        result['truncated_flag'] = bool(answer.response.flags & dns.flags.TC)
        result['rrsig_present_in_response'] = any(rrset.rdtype == dns.rdatatype.RRSIG for section in (answer.response.answer, answer.response.authority, answer.response.additional) for rrset in section)
        # The recursive resolver may have used TCP after truncation; dnspython's
        # high-level Answer does not expose which transport produced this response.
        result['transport'] = 'unknown (resolver-managed UDP/TCP)'

        if answer.rrset:
            result['records'] = [str(x).rstrip('.') for x in answer]
            result['ttl'] = answer.rrset.ttl
    except dns.resolver.NXDOMAIN:
        result['rcode'] = 'NXDOMAIN'
    except dns.resolver.NoAnswer:
        result['rcode'] = 'NOERROR'
    except dns.resolver.NoNameservers as exc:
        result['rcode'] = next((code for code in ('SERVFAIL', 'REFUSED', 'NOTIMP') if code in str(exc).upper()), None)
        result['error'] = 'NoNameservers'
    except dns.exception.Timeout:
        result.update(rcode=None, error='timeout')
    except (dns.exception.DNSException, OSError, ValueError) as exc:
        result.update(rcode=None, error=type(exc).__name__)
    result['duration_seconds'] = round(time.monotonic() - started, 3)
    return result


def analyze(host: str, resolver, max_depth: int, max_queries: int = 64, extra_types=(), budget=None) -> dict:
    observations = []
    def bounded(name, kind):
        if len(observations) >= max_queries:
            return {'rcode': None, 'records': [], 'ttl': None, 'error': 'DNS query limit reached'}
        if budget is not None and not budget.take(host, 'dns'):
            return {'rcode': None, 'records': [], 'ttl': None, 'error': 'request budget exhausted'}
        result = query(resolver, name, kind)
        observations.append(result)
        return result
    records = {kind: bounded(host, kind) for kind in ('CNAME', 'A', 'AAAA', 'NS')}
    chain, seen, current, observation = [], {host}, host, None
    for _ in range(max_depth):
        result = records['CNAME'] if current == host else bounded(current, 'CNAME')
        if result['rcode'] == 'NXDOMAIN':
            observation = 'CNAME target returned NXDOMAIN' if current != host else None
            break
        if result['rcode'] != 'NOERROR':
            observation = 'CNAME resolution inconclusive: ' + str(result.get('error') or result['rcode'])
            break
        if not result['records']:
            if current != host:
                a, aaaa = bounded(current, 'A'), bounded(current, 'AAAA')
                if a['rcode'] == 'NXDOMAIN' and aaaa['rcode'] == 'NXDOMAIN': observation = 'CNAME target returned NXDOMAIN'
                elif a['rcode'] != 'NOERROR' or aaaa['rcode'] != 'NOERROR': observation = 'CNAME target resolution inconclusive'
                elif not a['records'] and not aaaa['records']: observation = 'CNAME target has no A or AAAA records'
            break
        target = result['records'][0].lower().rstrip('.')
        chain.append({'from': current, 'target': target, 'ttl': result['ttl']})
        if target in seen:
            observation = 'CNAME loop detected'
            break
        seen.add(target)
        current = target
    else:
        observation = 'CNAME depth limit reached; resolution inconclusive'
    for kind in extra_types:
        records[kind] = bounded(host, kind)
    return {'records': records, 'chain': chain, 'observation': observation, 'queries': observations}
