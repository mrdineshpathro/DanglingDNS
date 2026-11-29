"""Local-only runtime readiness checks."""
import importlib.util
import re
import sys
import tempfile
from importlib import metadata
from pathlib import Path


def check(output=None):
    result = {'python_supported': sys.version_info >= (3, 9),
              'python_version': '.'.join(str(x) for x in sys.version_info[:3]), 'dependencies': {}}
    try:
        version = metadata.version('dnspython')
    except metadata.PackageNotFoundError:
        version = None
    installed = importlib.util.find_spec('dns') is not None
    match = re.fullmatch(r'(\d+)\.(\d+)(?:\.\d+)?', version or '')
    supported = bool(match and int(match[1]) == 2 and int(match[2]) >= 4)
    result['dependencies']['dnspython'] = {'available': installed, 'version': version, 'supported': supported}
    if output:
        parent = Path(output).parent
        writable = False
        if parent.is_dir():
            try:
                # Probe actual creation rights without retaining any file.
                with tempfile.TemporaryFile(dir=parent): pass
                writable = True
            except OSError:
                pass
        result['output_directory'] = {'exists': parent.is_dir(), 'writable': writable}
    result['ok'] = result['python_supported'] and installed and supported and (not output or result['output_directory']['writable'])
    return result
