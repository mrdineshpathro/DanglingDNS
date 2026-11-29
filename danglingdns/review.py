"""Local, report-bound review annotations; scanner evidence is never edited."""
import hashlib
import json
import os
import tempfile
from datetime import datetime, timezone
from pathlib import Path

LABELS = ('needs review', 'resolved')


def read_report(path):
    raw = Path(path).read_bytes()
    report = json.loads(raw)
    if not isinstance(report, dict) or report.get('report_version') != '1.0' or not isinstance(report.get('results'), list):
        raise ValueError('incompatible report: expected JSON report version 1.0')
    return report, hashlib.sha256(raw).hexdigest()


def findings(report):
    for ri, result in enumerate(report['results']):
        if not isinstance(result, dict) or not isinstance(result.get('hostname'), str) or not isinstance(result.get('findings'), list):
            raise ValueError('invalid report results')
        for fi, finding in enumerate(result['findings']):
            if not isinstance(finding, dict): raise ValueError('invalid report finding')
            payload = json.dumps([ri, fi, result['hostname'], finding], sort_keys=True, ensure_ascii=True, separators=(',', ':'))
            yield hashlib.sha256(payload.encode('utf-8')).hexdigest(), result['hostname'], finding


def read_sidecar(path, report_hash):
    data = json.loads(Path(path).read_bytes())
    if not isinstance(data, dict) or data.get('schema_version') != '1.0' or data.get('report_sha256') != report_hash:
        raise ValueError('warning: incompatible review file or report has changed; import refused')
    if not isinstance(data.get('reviews'), dict): raise ValueError('invalid reviews')
    for ident, value in data['reviews'].items():
        if not isinstance(ident, str) or not isinstance(value, dict) or value.get('label') not in LABELS or not isinstance(value.get('note'), str) or not isinstance(value.get('changed_at'), str):
            raise ValueError('invalid review entry')
    return data


def write_sidecar(path, data, create):
    dest = Path(path)
    fd, tmp = tempfile.mkstemp(prefix='.danglingdns-review-', dir=str(dest.parent), text=True)
    try:
        with os.fdopen(fd, 'w', encoding='utf-8') as f:
            json.dump(data, f, indent=2, ensure_ascii=True)
            f.write('\n')
        if create:
            os.link(tmp, dest)
            os.unlink(tmp)
        else:
            os.replace(tmp, dest)
    finally:
        if os.path.exists(tmp): os.unlink(tmp)


def update(report_path, sidecar_path, ident, label, note):
    if Path(report_path).resolve() == Path(sidecar_path).resolve(): raise ValueError('review file must not overwrite the scan report')
    if label not in LABELS or not isinstance(note, str) or len(note) > 4000: raise ValueError('invalid review label or note (maximum 4000 characters)')
    report, digest = read_report(report_path)
    ids = {item[0] for item in findings(report)}
    if ident not in ids: raise ValueError('finding ID is not present in this report')
    path = Path(sidecar_path)
    create = not path.exists()
    data = {'schema_version': '1.0', 'report_sha256': digest, 'reviews': {}} if create else read_sidecar(path, digest)
    data['reviews'][ident] = {'label': label, 'note': note, 'changed_at': datetime.now(timezone.utc).isoformat()}
    write_sidecar(path, data, create)


def export(report_path, sidecar_path, omit_notes=False):
    report, digest = read_report(report_path)
    sidecar = read_sidecar(sidecar_path, digest)
    ids = {item[0] for item in findings(report)}
    if set(sidecar['reviews']) - ids: raise ValueError('warning: review file contains IDs absent from report')
    reviews = {k: {key: v for key, v in val.items() if not (omit_notes and key == 'note')}
               for k, val in sidecar['reviews'].items()}
    report['reviews'] = {'disclaimer': 'Review labels are user supplied, not scanner verification.', 'entries': reviews}
    return report
