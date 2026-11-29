# DanglingDNS — Subdomain Takeover Checker

![DanglingDNS logo: blue shield with DNS nodes and a broken link](assets/logo.svg)

> **Use only on domains you own or are authorized to test.** All findings are potential issues requiring manual verification, not proof of takeover or exploitability.

A conservative Python 3 tool for observing DNS and optionally HTTP(S) for user-supplied hostnames. It never discovers new targets, creates accounts, claims resources, modifies DNS, bypasses access controls, executes JavaScript, submits forms, or sends request bodies. Dangling records can arise when a service is deleted or moved while a CNAME remains. A provider error page alone does not establish that a resource is available or claimable. Review [FEATURES.md](FEATURES.md) for implemented and explicitly unsupported features.

## Kali Linux installation

Requires Python 3.9 or newer. In Kali, use a virtual environment:

```sh
sudo apt update && sudo apt install python3 python3-venv git
git clone https://github.com/mrdineshpathro/DanglingDNS.git
cd DanglingDNS
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
python -m pip install .
danglingdns --help
```

## Examples

```sh
danglingdns app.example.com www.example.com --scope example.com --http
danglingdns -f examples/targets.txt --config examples/config.json -o report.json
danglingdns app.example.com --dns-server 192.0.2.53 --scope example.com
danglingdns -f examples/targets.txt --scope example.com --dry-run --save-targets normalized.txt
cat examples/targets.txt | danglingdns --stdin --scope example.com --format csv -o report.csv
danglingdns app.example.com --http --schemes https --scope example.com --redirects
danglingdns --fingerprints custom.json --validate-fingerprints
danglingdns --config examples/config.json --validate-config
danglingdns --compare old.json new.json
```

Choose exactly one input source: one or more hostname arguments, a file, or stdin. UTF-8 files may have a BOM; blank and full-line `#` comments are ignored. URLs, IP literals, wildcards, and invalid hostnames are rejected. Unicode is converted to IDNA, trailing dots are removed, and duplicates are suppressed. `--max-targets` limits input entries before deduplication. Repeat `--exclude` or use `--exclude-file` for exact-host exclusions. Skipped input reports its source and line; accepted results preserve original input. Scope filtering is optional for input but strongly recommended: `--scope example.com` accepts that domain and label-boundary subdomains only. The scope state and input counts are shown. Dry-run makes no network requests. Use `--help` for all options.

## Network and safety

DNS queries for supplied targets may involve external recursive DNS infrastructure and look up CNAME targets, but those targets are never independently added to HTTP scans. Recursive answers may be cached and are not equivalent to direct authoritative queries; the AA flag is included when available. NXDOMAIN, empty answers, timeouts, errors and depth limits are distinct observations. A broken resolution may be temporary. DNS queries are bounded per target; `--no-dns` disables this analysis.

HTTP is off by default. `--http` enables HTTP and HTTPS; use `--schemes https` for HTTPS only. GET is the default; `--method HEAD` sends no body and cannot match body rules. Connections only use standard ports, do not use environment proxy settings, never persist cookies, and request identity encoding. Compressed responses are **not inspected** and are reported as errors, rather than being decompressed without a trustworthy memory bound. Bodies are read up to the configured limit plus one byte and never stored in reports. A truncated body can cause missed fingerprints.

Every HTTP connection resolves the destination again, filters addresses, and connects to a validated IP while retaining the original hostname for Host and TLS SNI/certificate validation. Loopback, link-local, private and other non-global destinations are blocked by default. `--allow-private` explicitly permits non-global unicast and transition addresses and should be used only when the authorized scope covers the network; multicast remains blocked. DNS-rebinding protections do not apply to DNS resolver traffic itself. Redirects are disabled by default; `--redirects` requires an explicit scope and validates every destination before a new connection. HTTPS downgrades and nonstandard ports are blocked. Response URLs in reports omit queries and credentials. Fingerprints inspect bounded body text and headers, but headers and body are not saved. No proxy configuration is supported: proxying can prevent local enforcement of destination IP restrictions and must not be introduced without equivalent safeguards.

## Configuration and defaults

Configuration is a JSON object such as [examples/config.json](examples/config.json); keys use underscores in place of CLI hyphens, with `scope`, `dns_servers` and `schemes` arrays. CLI settings override file settings. Unknown keys are errors. `--show-config` displays effective settings; configurations contain no supported credentials. Defaults: scope and DNS server arrays empty (system recursive resolver); DNS enabled, timeout 3 seconds, CNAME depth 8 and 64 DNS queries; HTTP disabled, both schemes selected, timeout 5 seconds, 0 retries, redirects disabled, maximum 3 redirects, 20 HTTP requests per target, GET, 65,536-byte body limit, `DanglingDNS/1.0` User-Agent, private addresses blocked; concurrency 4 (maximum 32), delay 0; evidence limit 120 characters, redaction off, maximum 10,000 input entries, no label; JSON output, no output file, no overwrite, no color, normal verbosity and banner. `--no-color` and `NO_COLOR` disable color; non-TTY output is never colored. `--quiet` suppresses ordinary terminal output, not the authorization notice. A delay applies before each host and scheme, not as a global rate limit.

## Fingerprints and confidence

The [bundled example](danglingdns/fingerprints.json) is fictional, explicitly illustrative, and disabled. It is not a real provider fingerprint. There are no bundled real provider signatures. Supply independently reviewed rules using `--fingerprints custom.json`; no rules are automatically downloaded or updated. Review sources, dates and negative examples regularly, since provider responses can change without notice.

The versioned JSON schema is an object with `schema_version` equal to `"1.0"` and a `fingerprints` array (legacy array-only files are also accepted). Entries have unique nonempty `id` and `provider`, optional `description`, `sources` (array of strings), `last_reviewed` (string), `enabled` (boolean, default true), `illustrative` (boolean, default false; illustrative rules never match), `case_sensitive` (boolean, default false), and a nonempty `conditions` object. Conditions are `dns_suffix` (label-boundary suffix), `status` (100–599), `body_contains` (literal), and `headers` (header name to literal substring). All specified conditions must match; HTTP conditions must match the same response. Header names and DNS names are case-insensitive; `case_sensitive` controls literal body/header values. No regex is supported.

```json
{"schema_version":"1.0", "fingerprints":[
  {"id":"example", "provider":"Illustrative service", "description":"Not a real rule",
   "illustrative":true, "enabled":false, "sources":[], "last_reviewed":"2026-01-01",
   "conditions":{"dns_suffix":"example.invalid", "status":404, "body_contains":"not configured"}}
]}
```

Confidence is **medium** only for a matching rule combining DNS suffix and HTTP conditions; otherwise **low**, including DNS-only observations. Confidence never proves exploitability. Findings report their category and basis; matching literal evidence can be truncated with `--evidence-limit` or suppressed with `--redact-evidence`. `--findings-only` filters result rows, not overall counts. Check ownership with the provider without claiming resources, and remove or update stale records as appropriate.

False positives can result from temporary NXDOMAIN, intentionally non-web records, generic error pages, shared provider suffixes, and DNS cache behavior. False negatives can arise from unavailable or changed fingerprints, TLS errors, authentication, truncation, unsupported compression or encodings, DNS infrastructure differences, and disabled checks. A clean report does not establish safety.

## Reports and exit codes

`-o PATH --format json|csv|jsonl` saves a report; files are created atomically without overwrite by default (`--overwrite` opts in). Output directories must already exist. Reports can contain sensitive infrastructure details; protect and dispose of them appropriately. JSON report version 1.0 includes UTC start/end, duration, local UUID, tool/Python version, settings, fingerprint path and SHA-256, counts, skipped entries, results, observations, potential findings and errors. DNS queries contain type, name, timestamp, response code, records, TTL, authoritative flag, duration and errors; HTTP observations include sanitized URL, timestamp, timing, status, TLS state, body truncation and errors. JSONL has a summary line followed by result and skipped lines. CSV has a summary and flattened result rows; formula-like fields are escaped. [Sample JSON](examples/sample-output.json) illustrates the base format. Comparison operates only on local JSON files and labels differences as observations, not proof of a security change. Progress is on stderr, readable terminal results on stdout; machine-readable reports go to files.

Exit codes: **0** no findings/errors (including dry-run and validation), **1** potential findings without errors, **2** input/configuration/output error, **3** scan errors even if findings exist, **130** interrupted. Skipped inputs do not change the exit code: check counts. On interruption, the report is marked incomplete and includes completed results; running requests may need their timeouts to finish.

## Troubleshooting and development

DNS timeouts or SERVFAIL may reflect resolver reachability, temporary DNS failures, or split-horizon configuration; verify using authorized infrastructure. TLS failures are separate from findings; check certificate validity, hostname, trust store and network interception rather than disabling verification. For development, `python -m pip install -r requirements-dev.txt -e .` and `python -m pytest`; network calls in tests are mocked. See [CONTRIBUTING.md](CONTRIBUTING.md), [SECURITY.md](SECURITY.md), and [FEATURES.md](FEATURES.md).

MIT licensed; retain the copyright and license notice as specified in [LICENSE](LICENSE).

## Additional observations and architecture

Optional `--dns-extra SOA --dns-extra CAA --dns-extra MX --dns-extra TXT --dns-extra SRV` queries those types **at the supplied hostname only**, subject to the same DNS query cap. These are raw observations, not an audit of zone boundaries, mail claimability or verification tokens. SRV names often contain underscores and therefore may not be usable as input hostnames. TXT data may be sensitive and is included in JSON reports when requested. The response's AD, AA, TC and observed RRSIG-presence flags describe what the recursive resolver returned; AD is not an independent DNSSEC validation and missing RRSIGs do not prove a zone is unsigned. dnspython manages UDP/TCP fallback internally; the actual transport is not exposed by this implementation and is reported as unknown. The report includes aggregate DNS query p50/p95 and shared CNAME targets among supplied hostnames, without scanning the shared targets.

Verified TLS handshakes can include certificate subject, issuer, SAN, validity dates, certificate SHA-256, TLS version/cipher and timing. Failed handshakes remain errors, not takeover findings; unverified certificates are never fetched. HTTP response status text, connection time and time to response headers are observations. A SHA-256 is of the **inspected bounded bytes**, not necessarily the entire body; `body_truncated` indicates truncation. Compressed bodies are not hashed or decoded. Certificates and DNS information can be sensitive. The connection filter also blocks several known IPv6 transition prefixes by default; custom NAT64 and other network translation mechanisms cannot be inferred locally and require appropriate egress controls.

Fingerprint conditions may additionally use `statuses` (nonempty list of codes, mutually exclusive with `status`) and `headers_absent` (nonempty list of names), ANDed with other conditions. Optional `author` and `tags` are descriptive. `--lint-fingerprints` aliases validation; `--fingerprint-summary` lists rules without scanning. Use repeatable `--include-rules ID` or `--exclude-rules ID` to choose known IDs. Illustrative and disabled rules remain disabled even if selected. A single absent header or status is weak evidence, not proof. `--format markdown -o report.md` creates a concise Markdown report. Local JSON comparison now includes successful common-host DNS record changes; missing and failed observations are deliberately not interpreted as changes. A report can serve as a baseline without making additional network requests during comparison.

Module dependency overview (not a stable plugin API):

```text
cli -> targets, fingerprints, scanner, metrics, comparison, report
scanner -> dns, http, fingerprints
http -> targets; dns -> dnspython; report/comparison -> local files/data
```

`make install`, `make test`, `make lint` and `make build` are available; lint/build require separately installing `ruff`/`build`. See [FEATURES-301-500.md](FEATURES-301-500.md) for both separately numbered request lists, partial implementations and unsupported work.

## Planning, budgets, checkpoints, and accessibility

```sh
danglingdns -f examples/targets.txt --scope example.com --http --plan
danglingdns -f examples/targets.txt --scope example.com --http --max-requests 100 --confirm
danglingdns -f examples/targets.txt --scope example.com --max-requests 50 --checkpoint session.json
danglingdns -f examples/targets.txt --scope example.com --max-requests 50 --resume session.json --checkpoint-max-age 3600
danglingdns app.example.com --no-banner --ascii --no-color --audit-log audit.jsonl
```

`--plan` validates inputs and displays conservative upper bounds on **logical** DNS resolver calls and HTTP attempts; it does not connect to the network. `--max-requests` is a thread-safe, global limit on those logical calls and attempts. A permit is acquired immediately before each `dnspython` resolver invocation or HTTP attempt; DNS calls made by the OS to resolve HTTP destinations, resolver retransmissions/TCP fallback, and individual TCP connection attempts are **not counted**. Therefore the plan and budget are **not a bound on wire packets or total external network requests**. Use network-level controls where a hard egress limit is required. Scheduled workers cannot start another budgeted call once permits are exhausted; targets with no checks performed are skipped, partially checked targets remain marked `partial`, and the report is incomplete. Budget exhaustion exits 3. In-flight calls finish normally.

`--confirm` requests explicit approval before scanning. In non-interactive environments it fails closed unless `--yes` is supplied; no prompt occurs in dry-run or plan mode. `--scan-id` accepts at most 64 ASCII letters, digits, underscores and hyphens, starting with a letter or digit. It is metadata only, never used as a filename.

An optional new `--checkpoint PATH` writes completed, error-free target observations atomically after each target, without response bodies or headers. `--resume PATH` reuses only observations for **currently supplied, accepted and in-scope** targets, and rechecks observations older than `--checkpoint-max-age` seconds (default 86400); age is measured from target observation start. Changed semantic settings or fingerprint bytes, unsupported schema or tool version, malformed entries and future timestamps cause resume to fail with an explanatory warning/error instead of silently reusing data. Checkpoints are local trusted files, not signed evidence: protect them against tampering. Incomplete/failed observations are not reused. The request budget covers new work in the current invocation, not earlier checkpoint work. Scan results label observations `fresh` or `resumed`. Checkpoint creation is no-clobber; `--resume` updates that existing checkpoint, and requires an existing directory. A checkpoint write failure is reported and causes exit 3. No checkpoint is written by plan/dry-run.

`--audit-log PATH` creates a new, owner-only JSONL file with start/end, skipped targets, blocked redirects, and budget exhaustion; `--audit-verbosity verbose` also records per-target counts. It never stores response bodies. Audit logging is disabled unless requested and log files are never overwritten. Logs, reports, normalized target files and checkpoints can reveal sensitive infrastructure details; restrict access and delete unneeded files with standard local tools such as `rm -- audit.jsonl session.json report.json`, according to your organization's retention policy. Ordinary deletion may not securely erase copies, snapshots or SSD blocks.

For screen readers and limited terminals, use `--ascii --no-color --no-banner`; labels such as POTENTIAL, ERROR and INCONCLUSIVE never depend on color or icons. Progress is plain text on stderr, without animations; reports are written separately to files. Color-disabled status is explained on stderr in normal mode. `--quiet` suppresses normal messages but retains the authorization notice.

Report JSON schema compatibility policy: `report_version` is `1.0`; additive fields may appear without a version change and consumers should ignore unknown keys. Existing meanings will not intentionally change within a major version. A breaking format change requires a new major version; this policy does not promise that older binaries understand newer reports. Local comparison warns on different versions and is observational, not a security-change determination. Checkpoint schema/tool compatibility is stricter and requires an exact tool version.

## Scan profiles

`--profile conservative|dns-only|https-only` selects built-in defaults. Precedence is **common defaults → selected profile → explicitly supplied JSON configuration settings → explicit CLI options**; `--profile` chooses the profile in preference to a config file's `profile` key. A profile is not a policy lock: explicitly setting `--http` with `dns-only`, or selecting `--schemes http` with `https-only`, overrides its default. Inspect effective settings with `--show-config` and profile-specific values without scanning with `--profile https-only --show-profile`.

Profile overrides, with all other settings inherited from the documented common defaults:

| Profile | Settings applied |
| --- | --- |
| `conservative` (default) | `dns=true`, `http=false`, `schemes=["http","https"]`, `concurrency=4`, `retries=0`, `redirects=false`, `allow_private=false` |
| `dns-only` | `dns=true`, `http=false`, `schemes=["http","https"]` (schemes are inactive while HTTP is off) |
| `https-only` | `dns=true`, `http=true`, `schemes=["https"]`, `redirects=false`, `allow_private=false` |

Normal scope, address filtering, redirect, and TLS safeguards apply to every profile and its overrides; redirects still require explicit scope. Reports record both selected profile and effective settings.

## Local finding review

Reviews are **local user annotations**, not observations or re-verification. A `resolved` label is not a scanner guarantee. Preserve the original JSON report and create a separate sidecar:

```sh
danglingdns --review-list report.json
# Copy an ID from the JSON list.
danglingdns --review-add report.json --review-file reviews.json --review-id FINDING_ID --review-label 'needs review' --review-note 'Ask the owner to verify'
danglingdns --review-export report.json --review-file reviews.json -o reviewed.json
danglingdns --review-export report.json --review-file reviews.json --omit-review-notes --format html -o reviewed.html
```

Labels are `needs review` and `resolved`; notes are optional, limited to 4000 characters and may contain sensitive information (command-line text may also enter shell history). Updates record UTC change times in a private, atomically written sidecar. IDs depend on the report's finding content and position. The sidecar is bound to the SHA-256 of the **exact source report bytes**; reformatting or changing the report makes it incompatible and import is refused. Review exports support JSON and HTML, add review information separately, and never modify the source report or finding evidence. `--omit-review-notes` omits note text, not labels. Files are local and not cryptographically authenticated; protect them against tampering.

## Offline checks and HTML

`danglingdns --env-check [-o path/to/report.json]` checks the Python version, presence/version of dnspython and the configured output directory's ability to create a temporary file, with no network access. It removes the temporary file and does not create the report. `danglingdns --fingerprint-summary` outputs a machine-readable JSON list; filter with `--fingerprint-provider TEXT` and/or `--fingerprint-status active|disabled|illustrative`. Entries include any source references and last-reviewed dates, which are user-supplied metadata, not independently verified.

`--format html -o report.html` creates a self-contained, print-friendly report with accessible headings and a summary. It uses inline CSS and does not load JavaScript, external fonts, images, or other remote resources. HTML-escapes report and review text; like all reports it can contain sensitive infrastructure information. Protect the file appropriately.
