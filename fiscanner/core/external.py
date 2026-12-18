"""Handing discovery to Arjun and Parth when the operator has them installed.

This tool re-implements both ideas natively - `miner.py` is Arjun's binary
search, `rank.py` is Parth's name table - so neither binary is required and
nothing is skipped when they are missing.  But a hunter who already runs them
has them tuned, and Arjun in particular ships a 26,000-name wordlist and a
rate-limit handler that have seen far more targets than this one has.  So if
they are on PATH, their answers are merged in and marked with where they came
from; the ranking then treats an Arjun-found name the same way it treats one
this tool mined itself.

Nothing here ever confirms anything.  Both tools report *candidate
parameters*, and a candidate is only ever an input to the engine.
"""
import json
import os
import re
import shutil
import subprocess
import tempfile

from . import log

_TIMEOUT = 240


def available(name):
    return bool(shutil.which(name))


def _run(argv, timeout=_TIMEOUT):
    try:
        return subprocess.run(argv, capture_output=True, text=True,
                              timeout=timeout)
    except (subprocess.SubprocessError, OSError) as exc:
        log.debug('%s failed: %s' % (argv[0], exc))
        return None


def arjun(url, wordlist=None, method='GET', timeout=_TIMEOUT, stable=True):
    """Parameter names Arjun found on one endpoint.

    Arjun writes JSON as `{url: [names]}` or `{url: {"params": [...]}}`
    depending on the version, so both shapes are read.
    """
    binary = shutil.which('arjun')
    if not binary:
        return []

    handle, path = tempfile.mkstemp(suffix='.json', prefix='fiscanner-arjun-')
    os.close(handle)
    argv = [binary, '-u', url, '-oJ', path, '-m', method]
    if wordlist:
        argv += ['-w', wordlist]
    if stable:
        argv += ['--stable']
    log.verbose('running arjun against %s' % url)
    result = _run(argv, timeout)
    names = []
    try:
        if result is not None and os.path.getsize(path) > 0:
            with open(path, encoding='utf-8', errors='ignore') as file:
                payload = json.load(file)
            names = _arjun_names(payload)
    except (OSError, ValueError) as exc:
        log.debug('arjun output unreadable: %s' % exc)
    finally:
        try:
            os.unlink(path)
        except OSError:
            pass
    if names:
        log.verbose('arjun: %d parameter(s) on %s - %s'
                    % (len(names), url, ', '.join(sorted(names)[:12])))
    return sorted(set(names))


def _arjun_names(payload):
    names = []
    if isinstance(payload, dict):
        for value in payload.values():
            if isinstance(value, list):
                names += [str(item) for item in value]
            elif isinstance(value, dict):
                for key in ('params', 'parameters'):
                    if isinstance(value.get(key), list):
                        names += [str(item) for item in value[key]]
                    elif isinstance(value.get(key), dict):
                        names += [str(item) for item in value[key]]
    elif isinstance(payload, list):
        names += [str(item) for item in payload]
    return [name for name in names if name and len(name) < 64]


# Parth prints `parameter  risk1,risk2` or `url  parameter  risk`; the only
# thing wanted here is the name and whether it carried a class that points at
# a file being opened.
_PARTH_LINE = re.compile(r'^\s*(?:\S+\s+)?([A-Za-z0-9_.\[\]-]{1,64})\s+'
                         r'([a-z_,\s]+)\s*$')
# Not just `lfi`.  Parth grades an inclusion sink `rce` as often as `lfi` -
# `?page=` reaches an include, and an include is code execution - and `ssti`
# and `traversal` land on the same parameters.  The scanner used to look for
# `lfi` alone and threw the rest away.
INCLUSION_CLASSES = ('lfi', 'rfi', 'traversal', 'path', 'rce', 'ssti',
                     'command', 'cmdi', 'fileupload', 'ssrf')


def parth(urls, timeout=_TIMEOUT):
    """Run Parth over a set of URLs.  Returns {name: [classes]}."""
    binary = shutil.which('parth')
    if not binary or not urls:
        return {}

    handle, path = tempfile.mkstemp(suffix='.txt', prefix='fiscanner-parth-')
    with os.fdopen(handle, 'w', encoding='utf-8') as file:
        file.write('\n'.join(sorted(urls)[:5000]))
    log.verbose('running parth over %d url(s)' % len(urls))
    result = _run([binary, '-i', path], timeout)
    try:
        os.unlink(path)
    except OSError:
        pass
    if result is None:
        return {}

    found = {}
    for line in (result.stdout or '').splitlines():
        match = _PARTH_LINE.match(line)
        if not match:
            continue
        name, classes = match.group(1), match.group(2)
        pieces = [piece.strip() for piece in re.split(r'[,\s]+', classes) if piece.strip()]
        if not pieces:
            continue
        found.setdefault(name, [])
        found[name] += pieces
    if found:
        interesting = [name for name, classes in found.items()
                       if any(cls in INCLUSION_CLASSES for cls in classes)]
        log.verbose('parth: %d parameter name(s), %d file-inclusion '
                    'adjacent - %s' % (len(found), len(interesting),
                                       ', '.join(sorted(interesting)[:12])))
    return found
