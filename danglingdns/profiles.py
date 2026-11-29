"""Explicit profile overrides over the common conservative defaults."""
PROFILES = {
    'conservative': {'dns': True, 'http': False, 'schemes': ['http', 'https'], 'concurrency': 4,
                     'retries': 0, 'redirects': False, 'allow_private': False},
    'dns-only': {'dns': True, 'http': False, 'schemes': ['http', 'https']},
    'https-only': {'dns': True, 'http': True, 'schemes': ['https'], 'redirects': False, 'allow_private': False},
}
