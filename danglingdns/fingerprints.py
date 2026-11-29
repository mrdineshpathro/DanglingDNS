"""Validate and match all specified conditions, conservatively."""
import json
from pathlib import Path


def load(path: str, content: bytes = None) -> list:
    try:
        data = json.loads(content if content is not None else Path(path).read_bytes())
    except (OSError, ValueError) as exc:
        raise ValueError(f'cannot load fingerprints: {exc}') from exc
    if isinstance(data, dict):
        if set(data) != {'schema_version', 'fingerprints'} or data['schema_version'] != '1.0':
            raise ValueError('unsupported or invalid fingerprint schema version')
        data = data['fingerprints']
    if not isinstance(data, list):
        raise ValueError('fingerprints must be a JSON array')
    ids = set()
    for i, fp in enumerate(data):
        if not isinstance(fp, dict) or set(fp) - {'id', 'provider', 'illustrative', 'conditions', 'description', 'sources', 'last_reviewed', 'enabled', 'case_sensitive', 'author', 'tags'}:
            raise ValueError(f'fingerprint {i}: invalid fields')
        if not all(isinstance(fp.get(k), str) and fp[k].strip() for k in ('id', 'provider')) or fp['id'] in ids:
            raise ValueError(f'fingerprint {i}: id/provider must be nonempty strings and id unique')
        ids.add(fp['id'])
        if not isinstance(fp.get('illustrative', False), bool):
            raise ValueError(f'fingerprint {i}: illustrative must be boolean')
        for key in ('enabled', 'case_sensitive'):
            if key in fp and not isinstance(fp[key], bool): raise ValueError(f'fingerprint {i}: {key} must be boolean')
        for key in ('description', 'last_reviewed', 'author'):
            if key in fp and (not isinstance(fp[key], str) or not fp[key].strip()): raise ValueError(f'fingerprint {i}: {key} must be nonempty text')
        if 'sources' in fp and (not isinstance(fp['sources'], list) or any(not isinstance(x, str) or not x.strip() for x in fp['sources'])): raise ValueError(f'fingerprint {i}: sources must be an array of strings')
        if 'tags' in fp and (not isinstance(fp['tags'], list) or any(not isinstance(x, str) or not x.strip() for x in fp['tags'])): raise ValueError(f'fingerprint {i}: tags must be an array of strings')
        c = fp.get('conditions')
        if not isinstance(c, dict) or not c or set(c) - {'dns_suffix', 'status', 'statuses', 'body_contains', 'headers', 'headers_absent'}:
            raise ValueError(f'fingerprint {i}: invalid conditions')
        for key in ('dns_suffix', 'body_contains'):
            if key in c and (not isinstance(c[key], str) or not c[key].strip()):
                raise ValueError(f'fingerprint {i}: {key} must be nonempty text')
        if 'status' in c and (type(c['status']) is not int or not 100 <= c['status'] <= 599):
            raise ValueError(f'fingerprint {i}: invalid status')
        if 'statuses' in c and (not isinstance(c['statuses'], list) or not c['statuses'] or any(type(x) is not int or not 100 <= x <= 599 for x in c['statuses'])): raise ValueError(f'fingerprint {i}: statuses must be a nonempty array of HTTP status codes')
        if 'status' in c and 'statuses' in c: raise ValueError(f'fingerprint {i}: use status or statuses, not both')
        if 'headers_absent' in c and (not isinstance(c['headers_absent'], list) or not c['headers_absent'] or any(not isinstance(x, str) or not x.strip() for x in c['headers_absent'])): raise ValueError(f'fingerprint {i}: headers_absent must be an array of header names')
        if 'headers' in c and (not isinstance(c['headers'], dict) or not c['headers'] or any(not isinstance(k, str) or not k.strip() or not isinstance(v, str) or not v.strip() for k, v in c['headers'].items())):
            raise ValueError(f'fingerprint {i}: headers must map names to nonempty text')
    return data


def match(fps: list, dns: dict, http: list) -> list:
    matches = []
    targets = [x['target'] for x in dns['chain']]
    for fp in fps:
        # Illustrative examples are deliberately not used as real detection rules.
        if fp.get('illustrative', False) or not fp.get('enabled', True):
            continue
        c = fp['conditions']
        transform = (lambda x: x) if fp.get('case_sensitive', False) else str.lower
        suffix = c.get('dns_suffix', '').lower().strip('.')
        dns_match = bool(suffix and any(t == suffix or t.endswith('.' + suffix) for t in targets))
        if suffix and not dns_match:
            continue
        http_keys = set(c) & {'status', 'statuses', 'body_contains', 'headers', 'headers_absent'}
        candidates = http if http_keys else [None]
        for response in candidates:
            if response is not None and 'error' in response:
                continue
            if 'status' in c and response.get('status') != c['status']:
                continue
            if 'statuses' in c and response.get('status') not in c['statuses']:
                continue
            if 'body_contains' in c and transform(c['body_contains']) not in transform(response.get('body', '')):
                continue
            headers = {k.lower(): v for k, v in (response or {}).get('headers', {}).items()}
            if 'headers' in c and any(transform(v) not in transform(headers.get(k.lower(), '')) for k, v in c['headers'].items()):
                continue
            if 'headers_absent' in c and any(k.lower() in headers for k in c['headers_absent']):
                continue
            # Report only the matching literal, not arbitrary page content or headers.
            evidence = []
            if suffix: evidence.append('DNS target suffix: ' + suffix)
            if 'status' in c: evidence.append('HTTP status: ' + str(c['status']))
            if 'statuses' in c: evidence.append('HTTP status: ' + str(response['status']))
            if 'headers_absent' in c: evidence.extend('Header absent: ' + k for k in c['headers_absent'])
            if 'body_contains' in c: evidence.append('Body matched: ' + c['body_contains'][:120])
            if 'headers' in c: evidence.extend('Header matched: ' + k for k in c['headers'])
            matches.append({'id': fp['id'], 'provider': fp['provider'], 'evidence': evidence,
                            'confidence': 'medium' if dns_match and http_keys else 'low'})
            break
    return matches
