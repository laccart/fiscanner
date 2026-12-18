"""Logging.

Three levels of noise and one hard rule: nothing about an *unproven* finding
ever reaches the default output.  A lead that did not survive the confirmation
gate is a scan detail, so it lives at -v or -vv, never on the clean line.
"""
import sys
import threading

from .colors import BLUE, BOLD, CYAN, END, GREEN, GREY, RED, YELLOW

QUIET, NORMAL, VERBOSE, DEBUG = 0, 1, 2, 3

_level = NORMAL
_lock = threading.Lock()
_prefix = ''


def set_level(level):
    global _level
    _level = level


def level():
    return _level


def set_prefix(text):
    """Tag every line with the target it belongs to (queue mode)."""
    global _prefix
    _prefix = ('%s[%s]%s ' % (GREY, text, END)) if text else ''


def queued():
    """Is this one target out of a list?

    A queue prints a closing line per target, so the progress lines a single
    scan needs would only be said twice there.
    """
    return bool(_prefix)


def _emit(line, stream=None):
    # Looked up per call, not bound at import: a caller that replaces
    # sys.stdout - a test harness, a wrapper script, a pipe re-opened for
    # UTF-8 - has to get the scan's output too, or the log and the tool's own
    # prints end up in two different places.
    stream = stream or sys.stdout
    with _lock:
        stream.write(_prefix + line + '\n')
        stream.flush()


def info(message):
    if _level >= NORMAL:
        _emit('%s[*]%s %s' % (BLUE, END, message))


def good(message):
    if _level >= NORMAL:
        _emit('%s[+]%s %s' % (GREEN, END, message))


def hit(message):
    """A confirmed finding.  Prints at **every** level, -q included.

    This is the one thing the tool is for, so it is the one thing no
    verbosity setting suppresses.  `-q` is "nothing but this": it is what
    makes `fiscanner ... -q > findings.txt` a file of findings and nothing
    else, and it is why the progress and proof-upgrade lines live at -v -
    while a scan is running, the screen carries confirmed findings only.
    """
    _emit('%s[!]%s %s%s%s' % (RED, END, BOLD, message, END))


def warn(message):
    if _level >= NORMAL:
        _emit('%s[!]%s %s' % (YELLOW, END, message), sys.stderr)


def error(message):
    _emit('%s[x]%s %s' % (RED, END, message), sys.stderr)


def verbose(message):
    if _level >= VERBOSE:
        _emit('%s[v]%s %s' % (CYAN, END, message))


def debug(message):
    if _level >= DEBUG:
        _emit('%s[d] %s%s' % (GREY, message, END))


def plain(message=''):
    if _level >= NORMAL:
        _emit(message)
