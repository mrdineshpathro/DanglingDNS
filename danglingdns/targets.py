"""Target normalization and label-aware authorization scope."""
import re
import ipaddress

_LABEL = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")


def normalize(value: str) -> str:
    value = value.strip().lower()
    if value.endswith('..'):
        raise ValueError('invalid hostname syntax')
    value = value.removesuffix('.')
    if not value or len(value) > 253 or any(c in value for c in '/:@*'):
        raise ValueError("expected a hostname, not a URL, address or wildcard")
    try:
        value = value.encode('idna').decode('ascii').lower()
    except UnicodeError as exc:
        raise ValueError("invalid internationalized hostname") from exc
    if len(value) > 253 or any(not _LABEL.fullmatch(label) for label in value.split('.')):
        raise ValueError("invalid hostname syntax")
    try:
        ipaddress.ip_address(value)
    except ValueError:
        pass
    else:
        raise ValueError('IP addresses are not supported; supply a hostname')
    return value


def in_scope(host: str, scopes: list[str]) -> bool:
    return not scopes or any(host == s or host.endswith('.' + s) for s in scopes)
