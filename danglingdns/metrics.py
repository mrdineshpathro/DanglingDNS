"""Non-inferential aggregate summaries of observations in one scan."""
import math


def summarize(results):
    by_target = {}
    latencies = []
    for result in results:
        dns = result.get('dns', {})
        for hop in dns.get('chain', []):
            by_target.setdefault(hop['target'], set()).add(result['hostname'])
        for query in dns.get('queries', []):
            value = query.get('duration_seconds')
            if isinstance(value, (int, float)) and value >= 0:
                latencies.append(value)
    latencies.sort()
    def percentile(p):
        return latencies[max(0, math.ceil(p * len(latencies)) - 1)] if latencies else None
    return {'shared_cname_targets': [{'target': target, 'hostnames': sorted(hosts)}
                                      for target, hosts in sorted(by_target.items()) if len(hosts) > 1],
            'dns_query_latency_seconds': {'count': len(latencies), 'p50': percentile(.50), 'p95': percentile(.95)}}
