"""Private local checkpoints. Treat checkpoint files as trusted assessment data."""
import json
import os
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from . import __version__

# Only settings that can change observation semantics or authorization.
SEMANTIC_KEYS = ('scope', 'dns', 'dns_extra', 'dns_servers', 'dns_timeout', 'max_depth',
                 'max_dns_queries', 'http', 'schemes', 'allow_private', 'user_agent', 'method',
                 'http_timeout', 'retries', 'redirects', 'max_redirects', 'max_http_requests',
                 'body_limit', 'evidence_limit', 'redact_evidence', 'include_rules', 'exclude_rules')


def new(options, fingerprint_hash):
    return {'schema_version': '1.0', 'tool_version': __version__, 'fingerprint_sha256': fingerprint_hash,
            'settings': {k: options[k] for k in SEMANTIC_KEYS}, 'results': {}}


def load(path, options, fingerprint_hash, allowed_hosts, max_age):
    try:
        with open(path, encoding='utf-8') as f: data = json.load(f)
        expected = new(options, fingerprint_hash)
        if not isinstance(data, dict) or data.get('schema_version') != '1.0' or data.get('tool_version') != __version__:
            raise ValueError('incompatible checkpoint schema or tool version')
        if data.get('fingerprint_sha256') != fingerprint_hash:
            raise ValueError('warning: fingerprints changed; checkpoint reuse refused')
        if data.get('settings') != expected['settings']:
            raise ValueError('warning: scan configuration changed; checkpoint reuse refused')
        if not isinstance(data.get('results'), dict): raise ValueError('invalid checkpoint results')
        reused = []
        now = datetime.now(timezone.utc)
        for host, entry in data['results'].items():
            if not isinstance(host, str) or not isinstance(entry, dict) or not isinstance(entry.get('result'), dict):
                raise ValueError('invalid checkpoint entry')
            result = entry['result']
            timestamp = datetime.fromisoformat(entry['observed_at'])
            completed = datetime.fromisoformat(entry['completed_at'])
            if timestamp.tzinfo is None or completed.tzinfo is None or timestamp > completed or completed > now: raise ValueError('invalid checkpoint timestamp')
            if result.get('hostname') != host or not isinstance(result.get('findings'), list) or not isinstance(result.get('errors'), list) or not isinstance(result.get('dns'), dict) or not isinstance(result.get('http'), list):
                raise ValueError('invalid checkpoint result')
            if any(not isinstance(item, dict) or 'body' in item or 'headers' in item for item in result['http']): raise ValueError('invalid checkpoint HTTP observation')
            if any(not isinstance(finding, dict) or not isinstance(finding.get('reason'), str) or not isinstance(finding.get('confidence'), str) or not isinstance(finding.get('evidence', []), list) or any(not isinstance(x, str) for x in finding.get('evidence', [])) for finding in result['findings']): raise ValueError('invalid checkpoint finding')
            if any(not isinstance(error, str) for error in result['errors']): raise ValueError('invalid checkpoint errors')
            # Never reuse incomplete or failed observations.

            if host not in allowed_hosts or result['errors'] or result.get('partial') or (now - timestamp).total_seconds() > max_age:
                continue
            result = dict(result, observation_origin='resumed')
            reused.append(result)
        return data, reused
    except (OSError, TypeError, KeyError, ValueError) as exc:
        raise ValueError(f'cannot resume checkpoint: {exc}') from exc


def write(path, data, create=False):
    dest = Path(path)
    fd, temp = tempfile.mkstemp(prefix='.danglingdns-checkpoint-', dir=str(dest.parent), text=True)
    try:
        with os.fdopen(fd, 'w', encoding='utf-8') as f:
            json.dump(data, f, ensure_ascii=True, indent=2)
            f.write('\n')
        if create:
            os.link(temp, dest)
            os.unlink(temp)
        else:
            os.replace(temp, dest)
    finally:
        if os.path.exists(temp): os.unlink(temp)
