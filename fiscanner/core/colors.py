"""Terminal colours, disabled when the output is not a tty."""
import os
import sys

_ENABLED = sys.stdout.isatty() and os.environ.get('NO_COLOR') is None

if os.name == 'nt' and _ENABLED:      # enable VT sequences on modern consoles
    try:
        import ctypes
        kernel32 = ctypes.windll.kernel32
        kernel32.SetConsoleMode(kernel32.GetStdHandle(-11), 7)
    except Exception:
        _ENABLED = False


def _c(code):
    return code if _ENABLED else ''


END = _c('\033[0m')
BOLD = _c('\033[1m')
GREY = _c('\033[90m')
RED = _c('\033[91m')
GREEN = _c('\033[92m')
YELLOW = _c('\033[93m')
BLUE = _c('\033[94m')
MAGENTA = _c('\033[95m')
CYAN = _c('\033[96m')


def strip(text):
    """Remove colour codes - used when writing to files."""
    import re
    return re.sub(r'\033\[[0-9;]*m', '', text)
