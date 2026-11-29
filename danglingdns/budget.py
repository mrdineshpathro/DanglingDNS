"""Thread-safe budget of logical resolver calls and HTTP attempts."""
from threading import Lock


class Budget:
    def __init__(self, limit=None):
        self.limit = limit
        self.used = 0
        self.by_host = {}
        self.denied = False
        self.lock = Lock()

    def take(self, host, kind):
        with self.lock:
            if self.limit is not None and self.used >= self.limit:
                self.denied = True
                return False
            self.used += 1
            per_host = self.by_host.setdefault(host, {'dns': 0, 'http': 0})
            per_host[kind] += 1
            return True

    def host_used(self, host):
        with self.lock:
            return host in self.by_host

    def remaining(self):
        with self.lock:
            return None if self.limit is None else self.limit - self.used
