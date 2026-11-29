"""Command-line interface."""
import argparse
import concurrent.futures
import ipaddress
import json
import hashlib
import os
import uuid
import platform
import re
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from . import __version__
from . import checkpoint, review
from .environment import check as environment_check
from .profiles import PROFILES
from .audit import AuditLog
from .budget import Budget
from .comparison import compare
from .metrics import summarize
from .fingerprints import load
from .report import write_report

def scan(*args, **kwargs):
    # Keep offline environment diagnostics usable when dnspython is missing.
    from .scanner import scan as run_scan
    return run_scan(*args, **kwargs)

from .targets import normalize, in_scope

NOTICE = 'Use only on domains you own or are authorized to test.'
BANNER = r'''
  ____                    _ _             ____  _   _ ____
 |  _ \  __ _ _ __   __ _| (_)_ __   __ _|  _ \| \ | / ___|
 | | | |/ _` | '_ \ / _` | | | '_ \ / _` | | | |  \| \___ \
 | |_| | (_| | | | | (_| | | | | | | (_| | |_| | |\  |___) |
 |____/ \__,_|_| |_|\__, |_|_|_| |_|\__, |____/|_| \_|____/
                    |___/           |___/
 DanglingDNS — Subdomain Takeover Checker
 GitHub: https://github.com/mrdineshpathro
 Instagram: https://www.instagram.com/mr_dineshpatro
 Buy Me a Coffee: https://buymeacoffee.com/mrdineshpathro
'''
DEFAULTS = {'profile': 'conservative', 'scope': [], 'dns_servers': [], 'dns_timeout': 3.0, 'max_depth': 8, 'http': False,
            'http_timeout': 5.0, 'retries': 0, 'redirects': False, 'max_redirects': 3,
            'body_limit': 65536, 'concurrency': 4, 'delay': 0.0, 'quiet': False, 'verbose': False,
            'no_banner': False, 'findings_only': False, 'color': False, 'format': 'json',
            'output': None, 'max_requests': None, 'scan_id': None, 'ascii': False, 'dns': True, 'dns_extra': [], 'include_rules': [], 'exclude_rules': [], 'schemes': ['http', 'https'], 'allow_private': False, 'user_agent': 'DanglingDNS/1.0', 'method': 'GET', 'max_dns_queries': 64, 'max_http_requests': 20, 'evidence_limit': 120, 'redact_evidence': False, 'max_targets': 10000, 'label': None, 'overwrite': False, 'fingerprints': str(Path(__file__).with_name('fingerprints.json'))}


def escape(value, ascii_only=False):
    return ''.join(c if c.isprintable() and (not ascii_only or ord(c) < 128) else (f'\\x{ord(c):02x}' if ord(c) < 256 else f'\\u{ord(c):04x}' if ord(c) <= 65535 else f'\\U{ord(c):08x}') for c in str(value))


def parser():
    p = argparse.ArgumentParser(description='Passive, authorized checks. Findings require manual verification.',
        epilog='Examples: danglingdns app.example.com --scope example.com --http\n  danglingdns -f targets.txt --scope example.com -o report.json\n  cat targets.txt | danglingdns --stdin --no-banner', formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument('hostname', nargs='*', help='one or more hostnames')
    p.add_argument('-f', '--file', help='target file (one hostname per line)')
    p.add_argument('--stdin', action='store_true', help='read targets from standard input')
    p.add_argument('--config', help='JSON configuration file')
    p.add_argument('--profile', choices=tuple(PROFILES), default=None, help='scan profile (explicit config/CLI settings override it)')
    p.add_argument('--show-profile', action='store_true', help='display the selected profile defaults without scanning')
    p.add_argument('--env-check', action='store_true', help='check Python, dependencies and output directory offline')
    p.add_argument('--review-list', metavar='REPORT', help='list finding IDs from a local JSON report')
    p.add_argument('--review-add', metavar='REPORT', help='add or update a local review for this report')
    p.add_argument('--review-export', metavar='REPORT', help='export the report with its local reviews')
    p.add_argument('--review-file', help='local review sidecar file')
    p.add_argument('--review-id', help='finding ID from --review-list')
    p.add_argument('--review-label', choices=('needs review', 'resolved'))
    p.add_argument('--review-note', default='', help='local review note, maximum 4000 characters')
    p.add_argument('--omit-review-notes', action='store_true', help='omit note text from reviewed export')

    p.add_argument('--compare', nargs=2, metavar=('OLD', 'NEW'), help='compare two local JSON reports without scanning')
    p.add_argument('--validate-config', action='store_true', help='validate configuration without scanning')
    p.add_argument('--validate-fingerprints', '--lint-fingerprints', action='store_true', help='validate fingerprint file offline')
    p.add_argument('--show-config', action='store_true', help='show effective configuration without scanning')
    p.add_argument('--audit-log', help='create a local JSONL audit log (disabled by default)')
    p.add_argument('--audit-verbosity', choices=('normal', 'verbose'), default='normal')
    p.add_argument('--checkpoint', help='write an incremental local checkpoint (must not already exist)')
    p.add_argument('--resume', help='resume a compatible local checkpoint')
    p.add_argument('--checkpoint-max-age', type=int, default=86400, help='maximum reused observation age in seconds (default: 86400)')
    p.add_argument('--plan', action='store_true', help='show a network-free scan plan')
    p.add_argument('--confirm', action='store_true', help='ask for confirmation before network activity')
    p.add_argument('--yes', action='store_true', help='explicitly confirm the scan without a prompt')
    p.add_argument('--max-requests', type=int, default=None, help='global logical DNS/HTTP attempt budget')
    p.add_argument('--scan-id', default=None, help='safe local scan identifier')
    p.add_argument('--ascii', action=argparse.BooleanOptionalAction, default=None, help='ASCII-only terminal output')
    p.add_argument('--dry-run', action='store_true', help='validate targets without network requests')
    p.add_argument('--save-targets', help='save accepted normalized targets (no overwrite)')
    p.add_argument('--exclude', action='append', default=[], help='exclude exact hostname, repeatable')
    p.add_argument('--exclude-file', help='file of exact excluded hostnames')
    p.add_argument('--max-targets', type=int, default=None)
    p.add_argument('--dns-extra', action='append', choices=('SOA', 'CAA', 'MX', 'TXT', 'SRV'), default=None, help='query extra record type at supplied hostname; repeatable')
    p.add_argument('--dns', action=argparse.BooleanOptionalAction, default=None)
    p.add_argument('--allow-private', action=argparse.BooleanOptionalAction, default=None, help='explicitly allow non-global destination addresses')
    p.add_argument('--schemes', nargs='+', choices=['http', 'https'], default=None)
    p.add_argument('--method', choices=['GET', 'HEAD'], default=None)
    p.add_argument('--user-agent', default=None)
    p.add_argument('--max-dns-queries', type=int, default=None)
    p.add_argument('--max-http-requests', type=int, default=None, help='maximum requests per target across schemes')
    p.add_argument('--evidence-limit', type=int, default=None)
    p.add_argument('--redact-evidence', action=argparse.BooleanOptionalAction, default=None)
    p.add_argument('--label', default=None, help='local assessment label')
    p.add_argument('--overwrite', action=argparse.BooleanOptionalAction, default=None)

    p.add_argument('--scope', action='append', default=None, help='approved domain suffix; repeatable')
    p.add_argument('--dns-server', dest='dns_servers', action='append', default=None, help='DNS server IP; repeatable')
    p.add_argument('--dns-timeout', type=float, default=None)
    p.add_argument('--max-depth', type=int, default=None, help='maximum CNAME links')
    p.add_argument('--http', action=argparse.BooleanOptionalAction, default=None, help='enable HTTP and HTTPS')
    p.add_argument('--http-timeout', type=float, default=None)
    p.add_argument('--retries', type=int, default=None)
    p.add_argument('--redirects', action=argparse.BooleanOptionalAction, default=None, help='follow in-scope redirects')
    p.add_argument('--max-redirects', type=int, default=None)
    p.add_argument('--body-limit', type=int, default=None, help='maximum response body bytes')
    p.add_argument('-c', '--concurrency', type=int, default=None)
    p.add_argument('--delay', type=float, default=None, help='seconds before each host and HTTP request')
    p.add_argument('--include-rules', action='append', default=None, help='include only this fingerprint id; repeatable')
    p.add_argument('--exclude-rules', action='append', default=None, help='exclude this fingerprint id; repeatable')
    p.add_argument('--fingerprint-provider', help='filter fingerprint listing by provider substring')
    p.add_argument('--fingerprint-status', choices=('active', 'disabled', 'illustrative'), help='filter fingerprint listing by effective status')
    p.add_argument('--fingerprint-summary', action='store_true', help='list loaded fingerprints offline')
    p.add_argument('--fingerprints', default=None, help='custom JSON fingerprint file')
    p.add_argument('-o', '--output', default=None, help='report file')
    p.add_argument('--format', choices=('json', 'csv', 'jsonl', 'markdown', 'html'), default=None)
    p.add_argument('--findings-only', action=argparse.BooleanOptionalAction, default=None)
    p.add_argument('--quiet', action=argparse.BooleanOptionalAction, default=None)
    p.add_argument('--verbose', action=argparse.BooleanOptionalAction, default=None)
    p.add_argument('--color', action=argparse.BooleanOptionalAction, default=None, help='color terminal output on a TTY')
    p.add_argument('--no-banner', action='store_true', default=None, help='hide logo and links, not authorization notice')
    p.add_argument('--version', action='version', version=f'%(prog)s {__version__}')
    return p


def configuration(args):
    settings = DEFAULTS.copy()
    config = {}
    if args.config:
        try:
            config = json.loads(Path(args.config).read_text(encoding='utf-8'))
        except (OSError, ValueError) as exc:
            raise ValueError(f'cannot read config: {exc}') from exc
        if not isinstance(config, dict) or set(config) - set(DEFAULTS):
            raise ValueError('config must be an object with known setting names')
    profile = args.profile if args.profile is not None else config.get('profile', DEFAULTS['profile'])
    if not isinstance(profile, str) or profile not in PROFILES: raise ValueError('unknown scan profile')
    settings.update(PROFILES[profile])
    settings.update(config)
    settings['profile'] = profile
    for key in DEFAULTS:
        value = getattr(args, key, None)
        if value is not None:
            settings[key] = value
    for key in ('http', 'redirects', 'quiet', 'verbose', 'no_banner', 'findings_only', 'color', 'dns', 'allow_private', 'redact_evidence', 'overwrite', 'ascii'):
        if type(settings[key]) is not bool: raise ValueError(f'{key} must be a boolean')
    for key, low, high in [('max_depth', 1, 50), ('retries', 0, 10), ('max_redirects', 0, 10), ('body_limit', 1, 1048576), ('concurrency', 1, 32), ('max_targets', 1, 100000), ('max_dns_queries', 4, 1000), ('max_http_requests', 1, 100), ('evidence_limit', 1, 1000)]:
        if type(settings[key]) is not int or not low <= settings[key] <= high: raise ValueError(f'{key} must be an integer from {low} to {high}')
    for key, low, high in [('dns_timeout', 0.01, 120), ('http_timeout', 0.01, 120), ('delay', 0, 120)]:
        if type(settings[key]) not in (int, float) or not low <= settings[key] <= high: raise ValueError(f'{key} must be a number from {low} to {high}')
    for key in ('scope', 'dns_servers', 'include_rules', 'exclude_rules'):
        if not isinstance(settings[key], list) or any(not isinstance(x, str) for x in settings[key]): raise ValueError(f'{key} must be an array of strings')
    settings['scope'] = [normalize(s) for s in settings['scope']]
    for server in settings['dns_servers']:
        try: ipaddress.ip_address(server)
        except ValueError as exc: raise ValueError('dns_servers must contain IP addresses') from exc
    if settings['format'] not in ('json', 'csv', 'jsonl', 'markdown', 'html'): raise ValueError('format must be json, csv, jsonl, markdown or html')
    for key in ('fingerprints', 'output'):
        if settings[key] is not None and (not isinstance(settings[key], str) or not settings[key]): raise ValueError(f'{key} must be a path string')
    if not isinstance(settings['schemes'], list) or not settings['schemes'] or any(x not in ('http', 'https') for x in settings['schemes']) or len(set(settings['schemes'])) != len(settings['schemes']): raise ValueError('schemes must be a nonempty array of unique http/https values')
    if not isinstance(settings['dns_extra'], list) or len(set(settings['dns_extra'])) != len(settings['dns_extra']) or any(x not in ('SOA', 'CAA', 'MX', 'TXT', 'SRV') for x in settings['dns_extra']): raise ValueError('dns_extra must be an array of unique SOA, CAA, MX, TXT, or SRV values')
    if settings['method'] not in ('GET', 'HEAD'): raise ValueError('method must be GET or HEAD')
    if not isinstance(settings['user_agent'], str) or not settings['user_agent'] or any(ord(c) < 32 or ord(c) > 126 for c in settings['user_agent']): raise ValueError('user_agent must contain printable ASCII only')
    if settings['label'] is not None and not isinstance(settings['label'], str): raise ValueError('label must be text')
    if settings['max_requests'] is not None and (type(settings['max_requests']) is not int or not 1 <= settings['max_requests'] <= 10000000): raise ValueError('max_requests must be an integer from 1 to 10000000')
    if settings['scan_id'] is not None and (not isinstance(settings['scan_id'], str) or not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_-]{0,63}', settings['scan_id'])): raise ValueError('scan_id must contain 1-64 ASCII letters, digits, underscores or hyphens, starting with a letter or digit')
    if settings['redirects'] and not settings['scope']: raise ValueError('redirects require an explicit --scope')
    if settings['quiet'] and settings['verbose']: raise ValueError('quiet and verbose are mutually exclusive')
    return settings


def main(argv=None):
    p = parser()
    args = p.parse_args(argv)
    ascii_errors = bool(args.ascii)
    try:
        options = configuration(args)
        ascii_errors = options['ascii']
        if args.show_profile:
            print(json.dumps({'profile': options['profile'], 'defaults': PROFILES[options['profile']]}, indent=2))
            return 0
        if args.env_check:
            status = environment_check(options['output'])
            print(json.dumps(status, indent=2))
            return 0 if status['ok'] else 2
        review_commands = [args.review_list, args.review_add, args.review_export]
        if sum(bool(x) for x in review_commands) > 1: raise ValueError('choose only one review command')
        if args.review_list:
            report, _ = review.read_report(args.review_list)
            print(json.dumps([{'id': ident, 'hostname': host, 'reason': finding.get('reason', '')} for ident, host, finding in review.findings(report)], ensure_ascii=True, indent=2))
            return 0
        if args.review_add:
            if not args.review_file or not args.review_id or not args.review_label: raise ValueError('--review-add requires --review-file, --review-id, and --review-label')
            review.update(args.review_add, args.review_file, args.review_id, args.review_label, args.review_note)
            print('Review saved locally. Resolved is a user label, not scanner verification.')
            return 0
        if args.review_export:
            if not args.review_file or not options['output']: raise ValueError('--review-export requires --review-file and --output')
            if options['format'] not in ('json', 'html'): raise ValueError('review exports support --format json or html')
            output = Path(options['output'])
            protected = [args.review_export, args.review_file, args.config, options['fingerprints']]
            if any(x and output.resolve() == Path(x).resolve() for x in protected): raise ValueError('review export must not overwrite its inputs')
            report = review.export(args.review_export, args.review_file, args.omit_review_notes)
            write_report(report, str(output), options['format'], options['overwrite'])
            print('Reviewed report exported. Resolved is a user label, not scanner verification.')
            return 0
        if args.compare:
            old, new = [json.loads(Path(x).read_text(encoding='utf-8')) for x in args.compare]
            print(json.dumps(compare(old, new), indent=2, ensure_ascii=True))
            return 0
        fingerprint_content = Path(options['fingerprints']).read_bytes()
        fps = load(options['fingerprints'], fingerprint_content)
        known_rules = {fp['id'] for fp in fps}
        unknown = (set(options['include_rules']) | set(options['exclude_rules'])) - known_rules
        if unknown: raise ValueError('unknown fingerprint identifiers: ' + ', '.join(sorted(unknown)))
        if set(options['include_rules']) & set(options['exclude_rules']): raise ValueError('a fingerprint cannot be both included and excluded')
        fps = [fp for fp in fps if (not options['include_rules'] or fp['id'] in options['include_rules']) and fp['id'] not in options['exclude_rules']]
        if args.fingerprint_summary:
            listing = []
            for fp in fps:
                status = 'illustrative' if fp.get('illustrative', False) else 'active' if fp.get('enabled', True) else 'disabled'
                if args.fingerprint_status and args.fingerprint_status != status: continue
                if args.fingerprint_provider and args.fingerprint_provider.casefold() not in fp['provider'].casefold(): continue
                listing.append({'id': fp['id'], 'provider': fp['provider'], 'status': status,
                                'enabled': status == 'active', 'tags': fp.get('tags', []),
                                'sources': fp.get('sources', []), 'last_reviewed': fp.get('last_reviewed')})
            print(json.dumps(listing, ensure_ascii=True, indent=2))
            return 0
        fingerprint_hash = hashlib.sha256(fingerprint_content).hexdigest()
        if args.validate_config or args.validate_fingerprints or args.show_config:
            if args.show_config: print(json.dumps(options, indent=2))
            else: print('Validation successful.')
            return 0
        if args.checkpoint and args.resume: raise ValueError('use --checkpoint for a new session or --resume for an existing session, not both')
        if not 1 <= args.checkpoint_max_age <= 31536000: raise ValueError('checkpoint-max-age must be between 1 and 31536000 seconds')
        if args.audit_log:
            audit_path = Path(args.audit_log)
            protected_audit = [args.file, args.config, args.exclude_file, options['fingerprints'], args.save_targets, options['output'], args.checkpoint, args.resume]
            if any(x and audit_path.resolve() == Path(x).resolve() for x in protected_audit): raise ValueError('audit log must not overwrite input, output, or checkpoint files')
            if not audit_path.parent.is_dir() or audit_path.exists(): raise ValueError('audit log must be a new file in an existing directory')
        checkpoint_path = args.checkpoint or args.resume
        if checkpoint_path:
            cp = Path(checkpoint_path)
            protected_cp = [args.file, args.config, args.exclude_file, options['fingerprints'], args.save_targets, options['output']]
            if any(x and cp.resolve() == Path(x).resolve() for x in protected_cp): raise ValueError('checkpoint must not overwrite input or output files')
            if not cp.parent.is_dir(): raise ValueError('checkpoint directory does not exist')
            if args.checkpoint and cp.exists(): raise ValueError('checkpoint exists; use --resume or choose another path')
        if sum(bool(x) for x in (args.hostname, args.file, args.stdin)) != 1:
            raise ValueError('choose exactly one input source: hostname arguments, --file, or --stdin')
        if options['output']:
            dest = Path(options['output'])
            if not dest.parent.is_dir(): raise ValueError('output directory does not exist; create it explicitly')
            if not os.access(dest.parent, os.W_OK): raise ValueError('output directory is not writable')
            protected = [args.file, args.config, args.exclude_file, options['fingerprints'], args.save_targets]
            if any(x and dest.resolve() == Path(x).resolve() for x in protected): raise ValueError('output must not overwrite an input file')
            if dest.exists() and not options['overwrite']: raise ValueError('output exists; use --overwrite to replace it')
        if args.save_targets and Path(args.save_targets).exists(): raise ValueError('normalized target output already exists')
        if args.file:
            raw = [(line, args.file, n) for n, line in enumerate(Path(args.file).read_text(encoding='utf-8-sig').splitlines(), 1)]
        elif args.stdin:
            raw = [(line, 'stdin', n) for n, line in enumerate(sys.stdin.read().lstrip('\ufeff').splitlines(), 1)]
        else:
            raw = [(line, 'argument', n) for n, line in enumerate(args.hostname, 1)]
        exclusions = list(args.exclude)
        if args.exclude_file: exclusions += [x.strip() for x in Path(args.exclude_file).read_text(encoding='utf-8-sig').splitlines() if x.strip() and not x.lstrip().startswith('#')]
        exclusions = {normalize(x) for x in exclusions}
        raw = [(v, src, n) for v, src, n in raw if v.strip() and not v.lstrip().startswith('#')]
        if len(raw) > options['max_targets']: raise ValueError('input target limit exceeded')
    except (ValueError, OSError, UnicodeError, KeyError, TypeError) as exc:
        print(f'error: {escape(exc, ascii_errors)}', file=sys.stderr)
        return 2
    if not options['no_banner'] and not options['quiet']: print(BANNER.replace('—', '-') if options['ascii'] else BANNER, file=sys.stderr)
    print(NOTICE, file=sys.stderr)
    print('All findings are potential issues, not proof of exploitability; verify manually.', file=sys.stderr)
    hosts, seen, skipped, originals = [], set(), [], {}
    duplicate_count = invalid_count = 0
    for value, source, line in raw:
        original = value
        value = value.strip()
        try:
            host = normalize(value)
        except ValueError as exc:
            invalid_count += 1
            skipped.append({'target': original, 'source': source, 'line': line, 'reason': str(exc)})
            continue
        if host in seen:
            duplicate_count += 1
            continue
        seen.add(host)
        if host in exclusions or not in_scope(host, options['scope']):
            skipped.append({'target': original, 'source': source, 'line': line, 'reason': 'excluded hostname' if host in exclusions else 'outside approved domain suffix scope'})
        else:
            hosts.append(host)
            originals[host] = {'original_input': original, 'source': source, 'line': line}
    for item in skipped:
        if not options['quiet']: print(f"Skipped {escape(item['target'], options['ascii'])} ({escape(item['source'], options['ascii'])}:{item['line']}): {escape(item['reason'], options['ascii'])}", file=sys.stderr)
    if not options['quiet']:
        if not options['color'] or 'NO_COLOR' in os.environ or not sys.stdout.isatty(): print('Terminal color disabled.', file=sys.stderr)
        print(f"Scope filtering: {'enabled' if options['scope'] else 'disabled'}; accepted: {len(hosts)}, duplicates: {duplicate_count}, invalid: {invalid_count}, skipped: {len(skipped)}", file=sys.stderr)
    if args.save_targets:
        try:
            with open(args.save_targets, 'x', encoding='utf-8') as f: f.write(''.join(host + '\n' for host in hosts))
        except OSError as exc:
            print(f"error saving targets: {escape(exc, options['ascii'])}", file=sys.stderr); return 2
    if args.plan:
        dns_max = len(hosts) * options['max_dns_queries'] if options['dns'] else 0
        http_max = len(hosts) * options['max_http_requests'] if options['http'] else 0
        print('Scan plan (no network requests):')
        print(f"Targets: {len(hosts)}; DNS: {'enabled' if options['dns'] else 'disabled'}; HTTP schemes: {', '.join(options['schemes']) if options['http'] else 'disabled'}")
        print(f"Maximum logical DNS calls: {dns_max}; HTTP attempts: {http_max}; total: {dns_max + http_max}; budget: {options['max_requests'] if options['max_requests'] is not None else 'unlimited'}")
        print('Resolver retries, OS DNS lookups, and TCP connection attempts are not counted; actual network traffic may be higher.')
        return 0
    if args.dry_run:
        if not options['quiet']:
            for host in hosts: print(host)
        return 0
    if args.confirm and not args.yes:
        if not sys.stdin.isatty():
            print('error: --confirm requires an interactive terminal or explicit --yes', file=sys.stderr)
            return 2
        try:
            if input(f'Scan {len(hosts)} authorized target(s)? [y/N] ').strip().lower() not in ('y', 'yes'):
                print('Scan cancelled.', file=sys.stderr)
                return 2
        except (EOFError, KeyboardInterrupt):
            print('Scan cancelled.', file=sys.stderr)
            return 2
    scan_id = options['scan_id'] or str(uuid.uuid4())
    try:
        if args.resume:
            checkpoint_data, results = checkpoint.load(args.resume, options, fingerprint_hash, set(hosts), args.checkpoint_max_age)
        else:
            checkpoint_data, results = checkpoint.new(options, fingerprint_hash), []
            if args.checkpoint: checkpoint.write(args.checkpoint, checkpoint_data, create=True)
    except (ValueError, OSError) as exc:
        print(f"error: {escape(exc, options['ascii'])}", file=sys.stderr)
        return 2
    try:
        audit = AuditLog(args.audit_log, args.audit_verbosity == 'verbose') if args.audit_log else None
    except OSError as exc:
        print(f"error creating audit log: {escape(exc, options['ascii'])}", file=sys.stderr)
        return 2
    if audit:
        audit.emit('scan_start', scan_id=scan_id)
        for item in skipped: audit.emit('target_skipped', target=item['target'], reason=item['reason'])
    reused = {r['hostname'] for r in results}
    # Discard entries outside the current input/scope or too old, and do not carry them forward.
    checkpoint_data['results'] = {host: entry for host, entry in checkpoint_data['results'].items() if host in reused}
    start = datetime.now(timezone.utc)
    clock = time.monotonic()
    budget = Budget(options['max_requests'])
    runtime_options = dict(options, _budget=budget)
    executor = concurrent.futures.ThreadPoolExecutor(max_workers=options['concurrency'])
    interrupted = False
    checkpoint_failed = False
    def run_target(host):
        observed_at = datetime.now(timezone.utc).isoformat()
        result = scan(host, runtime_options, fps)
        result['observation_started_at'] = observed_at
        return result
    try:
        futures = {executor.submit(run_target, host): host for host in hosts if host not in reused}
        for future in concurrent.futures.as_completed(futures):
            host = futures[future]
            try: result = future.result()
            except Exception as exc:
                result = {'hostname': host, 'dns': {}, 'http': [], 'findings': [], 'errors': [f'scan failed: {type(exc).__name__}']}
            if budget.denied and not budget.host_used(host) and (options['dns'] or options['http']):
                skipped.append({'target': host, 'reason': 'request budget exhausted before any checks', **originals[host]})
                if audit: audit.emit('target_skipped', target=host, reason='request budget exhausted before any checks')
            else:
                if audit:
                    for response in result.get('http', []):
                        if response.get('error_type') == 'redirect': audit.emit('redirect_blocked', target=host, reason=response.get('error', 'redirect blocked'))
                    if audit.verbose: audit.emit('target_completed', target=host, findings=len(result['findings']), errors=len(result['errors']))
                result['observation_origin'] = 'fresh'
                result['partial'] = any('request budget exhausted' in error for error in result['errors'])
                results.append(result)
                if checkpoint_path and not result['errors'] and not result['partial']:
                    checkpoint_data['results'][host] = {'observed_at': result['observation_started_at'], 'completed_at': datetime.now(timezone.utc).isoformat(), 'result': result}
                    try:
                        checkpoint.write(checkpoint_path, checkpoint_data)
                    except OSError as exc:
                        checkpoint_failed = True
                        print(f"checkpoint error: {escape(exc, options['ascii'])}", file=sys.stderr)
            if not options['quiet']:
                if sys.stderr.isatty(): print(f"Progress: {len(results)}/{len(hosts)}", file=sys.stderr)
                if options['verbose']:
                    print(f"{host}: {len(result['findings'])} potential finding(s), {len(result['errors'])} error(s)", file=sys.stderr)
    except KeyboardInterrupt:
        interrupted = True
        for future in futures: future.cancel()
        print('\nInterrupted; reporting completed targets.', file=sys.stderr)
    finally:
        executor.shutdown(wait=True, cancel_futures=True)
    if audit:
        if budget.denied: audit.emit('budget_exhausted', limit=budget.limit, used=budget.used)
        audit.emit('scan_end', interrupted=interrupted, completed=len(results), budget_used=budget.used)
        audit.close()
        if audit.failed: print('error: audit log write failed', file=sys.stderr)
    order = {h: i for i, h in enumerate(hosts)}
    results.sort(key=lambda x: order[x['hostname']])
    for result in results: result.update(originals[result['hostname']])
    counts = {'scanned': len(results), 'findings': sum(len(r['findings']) for r in results),
              'errors': sum(len(r['errors']) for r in results), 'skipped': len(skipped), 'accepted': len(hosts), 'duplicates': duplicate_count, 'invalid': invalid_count}
    report = {'report_version': '1.0', 'start_time': start.isoformat(), 'end_time': datetime.now(timezone.utc).isoformat(),
              'duration_seconds': round(time.monotonic() - clock, 3), 'counts': counts,
              'metrics': summarize(results), 'request_budget': {'limit': budget.limit, 'used': budget.used, 'exhausted': budget.denied}, 'interrupted': interrupted, 'incomplete': interrupted or checkpoint_failed or budget.denied or len(results) < len(hosts), 'scan_id': scan_id, 'tool_version': __version__, 'python_version': platform.python_version(), 'profile': options['profile'], 'environment': {'system': platform.system(), 'architecture': platform.machine()}, 'label': options['label'], 'settings': {k: v for k, v in options.items() if k not in ('output', 'fingerprints')}, 'fingerprint_file': options['fingerprints'], 'fingerprint_sha256': fingerprint_hash, 'results': [r for r in results if r['findings']] if options['findings_only'] else results,
              'skipped': [] if options['findings_only'] else skipped,
              'guidance': 'Manually verify DNS and service ownership with the provider without claiming resources; remove stale records or restore the authorized configuration. Confidence is not proof of exploitability.'}
    if options['output']:
        try: write_report(report, options['output'], options['format'], options['overwrite'])
        except OSError as exc:
            print(f"error writing report: {escape(exc, options['ascii'])}", file=sys.stderr)
            return 2
    if not options['quiet']:
        for result in report['results']:
            if result['findings']:
                for finding in result['findings']:
                    label = 'POTENTIAL'
                    if options['color'] and 'NO_COLOR' not in os.environ and sys.stdout.isatty(): label = '\033[33mPOTENTIAL\033[0m'
                    print(f"{label} {escape(result['hostname'], options['ascii'])}: {escape(finding['reason'], options['ascii'])} [{escape(finding['confidence'], options['ascii'])}] {escape(finding.get('dns_record', ''), options['ascii'])}")
                    if finding.get('provider'): print(f"  Provider: {escape(finding['provider'], options['ascii'])}; fingerprint: {escape(finding['fingerprint'], options['ascii'])}; evidence: {escape('; '.join(finding['evidence']), options['ascii'])}")
            elif not options['findings_only']: print(f"INCONCLUSIVE {result['hostname']}: no potential finding observed")
            if not options['findings_only']:
                for error in result['errors']: print(f"  ERROR {result['hostname']}: {escape(error, options['ascii'])}")
        print(f"Scanned: {counts['scanned']}; potential findings: {counts['findings']}; errors: {counts['errors']}; skipped: {counts['skipped']}")
        print(report['guidance'])
    if interrupted: return 130
    if (audit and audit.failed) or checkpoint_failed or budget.denied or counts['errors']: return 3
    return 1 if counts['findings'] else 0


if __name__ == '__main__':
    sys.exit(main())
