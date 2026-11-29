"""Compare local reports, never interpret changes as vulnerabilities."""


def compare(old: dict, new: dict) -> dict:
    def findings(report):
        return {(r['hostname'], f.get('category', ''), f.get('fingerprint', ''), f['reason'])
                for r in report['results'] for f in r.get('findings', [])}
    before, after = findings(old), findings(new)
    old_hosts = {r['hostname']: r for r in old['results']}
    new_hosts = {r['hostname']: r for r in new['results']}
    changes = []
    # Only compare successfully observed RRsets for hosts present in both reports.
    for host in sorted(old_hosts.keys() & new_hosts.keys()):
        left = old_hosts[host].get('dns', {}).get('records', {})
        right = new_hosts[host].get('dns', {}).get('records', {})
        for kind in sorted(left.keys() & right.keys()):
            a, b = left[kind], right[kind]
            if a.get('error') or b.get('error') or a.get('rcode') not in ('NOERROR', 'NXDOMAIN') or b.get('rcode') not in ('NOERROR', 'NXDOMAIN'):
                continue
            x = {'rcode': a['rcode'], 'records': sorted(a.get('records', []))}
            y = {'rcode': b['rcode'], 'records': sorted(b.get('records', []))}
            if x != y: changes.append({'hostname': host, 'type': kind, 'before': x, 'after': y})
    return {'disclaimer': 'Differences are observations, not proof of a security change. Missing or failed observations are not compared.',
            'version_mismatch': old.get('report_version') != new.get('report_version'),
            'added': sorted(after - before), 'removed': sorted(before - after), 'dns_changes': changes}
