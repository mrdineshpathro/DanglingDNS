"""Direct, address-pinned HTTP. No proxy, cookie jar, credentials, or decompression."""
import http.client
import hashlib
import ipaddress
import socket
import ssl
import time
from datetime import datetime, timezone
from urllib.parse import urljoin, urlsplit, urlunsplit
from .targets import normalize, in_scope

_TRANSITION_NETWORKS = tuple(ipaddress.ip_network(x) for x in ('64:ff9b::/96', '64:ff9b:1::/48', '2002::/16', '2001::/32'))


def addresses(host, port, allow_private):
    """Resolve anew for each attempt; never connect using an unvalidated hostname."""
    answers = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    valid = []
    for family, socktype, proto, _, sockaddr in answers:
        ip = ipaddress.ip_address(sockaddr[0].split('%')[0])
        # Transition addresses can embed a private IPv4 destination even when
        # the enclosing IPv6 prefix is considered global by ipaddress.
        transition = ip.version == 6 and any(ip in network for network in _TRANSITION_NETWORKS)
        if not ip.is_multicast and (allow_private or (ip.is_global and not transition)):
            valid.append((family, socktype, proto, sockaddr))
    if not valid:
        raise ValueError('destination has no permitted addresses')
    return valid


def request_once(url, timeout, body_limit, allow_private, user_agent, method):
    parts = urlsplit(url)
    host = normalize(parts.hostname or '')
    port = 443 if parts.scheme == 'https' else 80
    candidates = addresses(host, port, allow_private)
    last_error = None
    for family, socktype, proto, sockaddr in candidates:
        sock = None
        connection = None
        request_started = False
        try:
            sock = socket.socket(family, socktype, proto)
            sock.settimeout(timeout)
            connected_at = time.monotonic()
            sock.connect(sockaddr)
            connect_seconds = round(time.monotonic() - connected_at, 3)
            tls_details = None
            if parts.scheme == 'https':
                handshake_start = time.monotonic()
                sock = ssl.create_default_context().wrap_socket(sock, server_hostname=host)
                cert = sock.getpeercert()
                der = sock.getpeercert(binary_form=True)
                tls_details = {'version': sock.version(), 'cipher': sock.cipher(),
                               'certificate_sha256': hashlib.sha256(der).hexdigest() if der else None,
                               'subject': cert.get('subject'), 'issuer': cert.get('issuer'),
                               'subject_alt_names': cert.get('subjectAltName'),
                               'not_before': cert.get('notBefore'), 'not_after': cert.get('notAfter'),
                               'handshake_seconds': round(time.monotonic() - handshake_start, 3)}

            connection = http.client.HTTPConnection(host, port, timeout=timeout)
            connection.sock = sock
            path = urlunsplit(('', '', parts.path or '/', parts.query, ''))
            request_started = True
            connection.request(method, path, headers={'Host': host, 'User-Agent': user_agent,
                               'Accept-Encoding': 'identity', 'Connection': 'close'})
            first_byte_start = time.monotonic()
            response = connection.getresponse()
            ttfb = round(time.monotonic() - first_byte_start, 3)
            headers = dict(response.getheaders())
            metadata = {'status_text': getattr(response, 'reason', None), 'connect_seconds': connect_seconds,
                        'ttfb_seconds': ttfb, 'tls_details': tls_details}
            # Do not decompress untrusted streams. Compressed pages are inconclusive.
            encoding = response.getheader('Content-Encoding', 'identity').lower().strip()
            if encoding not in ('', 'identity'):
                return {'status': response.status, 'headers': headers, 'body': '',
                        'body_truncated': False, 'body_error': 'compressed response not inspected', **metadata}
            body = response.read(body_limit + 1) if method == 'GET' else b''
            return {'status': response.status, 'headers': headers,
                    'body': body[:body_limit].decode('utf-8', errors='replace'),
                    'body_truncated': len(body) > body_limit, 'body_bytes_inspected': len(body[:body_limit]),
                    'body_sha256': hashlib.sha256(body[:body_limit]).hexdigest() if method == 'GET' else None, **metadata}
        except ssl.SSLError:
            raise
        except (OSError, http.client.HTTPException) as exc:
            if request_started:
                raise
            last_error = exc
        finally:
            if connection: connection.close()
            elif sock: sock.close()
    if last_error:
        raise last_error
    raise OSError('no usable address')


def fetch(host: str, scheme: str, scopes: list[str], timeout: float, retries: int,
          redirects: bool, max_redirects: int, body_limit: int, *, allow_private=False,
          user_agent='DanglingDNS/1.0', method='GET', max_requests=20, budget=None):
    url = f'{scheme}://{host}/'
    requests_made = 0
    started = time.monotonic()
    timestamp = datetime.now(timezone.utc).isoformat()
    tls = 'not attempted'
    def finish(result):
        result.update({'scheme': scheme, 'timestamp': timestamp,
                       'duration_seconds': round(time.monotonic() - started, 3),
                       'tls': tls, 'requests': requests_made,
                       # Never expose query strings, fragments, or credentials.
                       'url': urlunsplit((urlsplit(url).scheme, urlsplit(url).netloc, urlsplit(url).path, '', ''))})
        return result
    visited = {url}
    for depth in range(max_redirects + 1):
        response = None
        for attempt in range(retries + 1):
            if requests_made >= max_requests:
                return finish({'error': 'HTTP request limit reached', 'error_type': 'limit'})
            if budget is not None and not budget.take(host, 'http'):
                return finish({'error': 'request budget exhausted', 'error_type': 'budget'})
            requests_made += 1
            try:
                response = request_once(url, timeout, body_limit, allow_private, user_agent, method)
                if urlsplit(url).scheme == 'https': tls = 'succeeded'
                break
            except ssl.SSLCertVerificationError as exc:
                tls = 'failed'
                return finish({'error': 'TLS certificate verification failed', 'error_type': 'tls',
                               'verification_code': exc.verify_code})
            except ssl.SSLError:
                tls = 'failed'
                return finish({'error': 'TLS verification failed', 'error_type': 'tls'})
            except ValueError:
                return finish({'error': 'destination address blocked or invalid', 'error_type': 'address'})
            except (OSError, http.client.HTTPException) as exc:
                if attempt == retries:
                    return finish({'error': type(exc).__name__, 'error_type': 'network'})
        location = next((v for k, v in response['headers'].items() if k.lower() == 'location'), None)
        if redirects and response['status'] in (301, 302, 303, 307, 308) and location:
            if depth >= max_redirects:
                return finish({'error': 'redirect limit reached', 'error_type': 'redirect'})
            new_url = urljoin(url, location)
            parts = urlsplit(new_url)
            try:
                destination = normalize(parts.hostname or '')
                port = parts.port
            except ValueError:
                return finish({'error': 'invalid redirect destination', 'error_type': 'redirect'})
            if parts.scheme not in ('http', 'https') or parts.username or parts.password:
                return finish({'error': 'unsupported or credentialed redirect', 'error_type': 'redirect'})
            if not scopes or not in_scope(destination, scopes):
                return finish({'error': 'redirect blocked: explicit scope required and destination must be in scope', 'error_type': 'redirect'})
            if (port and port != (443 if parts.scheme == 'https' else 80)) or (urlsplit(url).scheme == 'https' and parts.scheme != 'https'):
                return finish({'error': 'unsafe redirect rejected', 'error_type': 'redirect'})
            if new_url in visited:
                return finish({'error': 'redirect loop detected', 'error_type': 'redirect'})
            visited.add(new_url)
            url = new_url
            continue
        return finish(response)
    return finish({'error': 'redirect limit reached', 'error_type': 'redirect'})
