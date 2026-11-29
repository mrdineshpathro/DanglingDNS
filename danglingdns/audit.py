"""Opt-in append-only, body-free local JSON Lines audit events."""
import json
import os
from datetime import datetime, timezone


class AuditLog:
    def __init__(self, path, verbose=False):
        fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        self.file = os.fdopen(fd, 'w', encoding='utf-8')
        self.verbose = verbose
        self.failed = False

    def emit(self, event, **fields):
        if self.failed:
            return
        try:
            self.file.write(json.dumps({'timestamp': datetime.now(timezone.utc).isoformat(), 'event': event, **fields}, ensure_ascii=True) + '\n')
            self.file.flush()
        except OSError:
            self.failed = True

    def close(self):
        try:
            self.file.close()
        except OSError:
            self.failed = True
