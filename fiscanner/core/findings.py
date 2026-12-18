"""The finding model.

There is one status.  A lead that did not survive the confirmation gate is
not a finding with a lower grade - it is a scan detail, it stays in the log
at -v, and it never reaches the report or the screen.
"""
import time

CONFIRMED = 'CONFIRMED'

# Path traversal and file inclusion are two different weaknesses with two
# different fixes, and a report that picks the wrong one gets argued with.
# The rule used here: if the proof is that a *file's content* came back, the
# weakness is the path (CWE-22).  If the proof is that the file was
# *interpreted*, the weakness is the include (CWE-98).
CWE_TRAVERSAL = 'CWE-22'
CWE_TRAVERSAL_NAME = ("Improper Limitation of a Pathname to a Restricted "
                      "Directory ('Path Traversal')")
CWE_INCLUSION = 'CWE-98'
CWE_INCLUSION_NAME = ("Improper Control of Filename for Include/Require "
                      "Statement in PHP Program ('PHP Remote File Inclusion')")
CWE_SSRF = 'CWE-918'
CWE_SSRF_NAME = 'Server-Side Request Forgery (SSRF)'

# What each technique proves, in the words a triager needs.
TECHNIQUE = {
    'read': 'Local file read (the file\'s own content returned)',
    'wrapper': 'Source disclosure through php://filter',
    'chain': 'Remote code execution through a php://filter chain',
    'data': 'Remote code execution through an inclusion wrapper',
    'rfi': 'Remote file inclusion',
    'rfi-fetch': 'Server-side fetch of an attacker-supplied URL',
    'oracle': 'Blind local file read (confirmed by predicting file content)',
}

# Ordering for the report, strongest proof first.  Code execution outranks a
# read; a read whose content came back outranks one recovered a bit at a time.
STRENGTH = {'chain': 0, 'data': 1, 'rfi': 2, 'wrapper': 3, 'read': 4,
            'oracle': 5, 'rfi-fetch': 6}

EXECUTES = ('chain', 'data', 'rfi')
READS = ('read', 'wrapper', 'oracle')


class Finding:
    def __init__(self, technique, target, payload, evidence, os_family=None,
                 language=None, sink=None, files=None, proof=None, extra=None):
        self.technique = technique
        self.target = target
        self.url = target.base_url
        self.param = target.param
        self.place = target.place
        self.method = target.method
        self.payload = payload
        self.evidence = list(evidence or [])     # human-readable proof steps
        self.os_family = os_family
        self.language = language
        self.sink = sink                         # the function that opens it
        self.files = list(files or [])           # paths proven readable
        self.proof = proof or {}                 # machine-readable facts
        self.extra = extra or {}
        self.status = CONFIRMED
        self.found_at = time.strftime('%Y-%m-%d %H:%M:%S')

    # ------------------------------------------------------------ verdicts --
    @property
    def executes(self):
        return self.technique in EXECUTES

    @property
    def severity(self):
        if self.executes:
            return 'critical'
        if self.technique == 'rfi-fetch':
            return 'high'
        # A read is critical when what it reached is critical: a private key,
        # a password hash database, or the process environment where the
        # deployment's own credentials live.  Otherwise it is high, which is
        # where arbitrary file read sits on its own.
        if self.extra.get('credentials') or self.extra.get('escalation'):
            return 'critical'
        return 'high'

    @property
    def label(self):
        return TECHNIQUE.get(self.technique, self.technique)

    @property
    def cwe(self):
        if self.technique == 'rfi-fetch':
            return CWE_SSRF
        if self.technique in ('chain', 'data', 'rfi', 'wrapper'):
            return CWE_INCLUSION
        return CWE_TRAVERSAL

    @property
    def cwe_name(self):
        return {CWE_SSRF: CWE_SSRF_NAME,
                CWE_INCLUSION: CWE_INCLUSION_NAME}.get(self.cwe,
                                                       CWE_TRAVERSAL_NAME)

    @property
    def headline(self):
        if self.executes:
            return 'REMOTE CODE EXECUTION CONFIRMED'
        if self.technique == 'rfi-fetch':
            return 'SERVER-SIDE REQUEST FORGERY CONFIRMED'
        return 'FILE INCLUSION CONFIRMED'

    def key(self):
        return self.target.key()

    def line(self, compact=False):
        """The screen form of a finding."""
        head = '%s  %s%s' % (self.headline, self.label,
                             '  [%s]' % self.os_family if self.os_family else '')
        where = '%s %s [%s: %s]' % (self.method, self.url, self.place, self.param)
        lines = ['%s\n      %s' % (head, where)]
        lines.append('      payload : %s' % _printable(self.payload))
        if self.files:
            lines.append('      read    : %s' % ', '.join(self.files[:6]))
        if self.extra.get('marker'):
            lines.append('      marker  : %s (generated server-side, never '
                         'sent as text)' % self.extra['marker'])
        if self.extra.get('credentials'):
            lines.append('      secrets : %s'
                         % ', '.join(self.extra['credentials'][:4]))
        if compact:
            return '\n'.join(lines)
        for item in self.evidence:
            lines.append('      proof   : %s' % item)
        if self.extra.get('escalation'):
            for note in self.extra['escalation'][:3]:
                lines.append('      chain   : %s' % note)
        return '\n'.join(lines)


def _printable(text):
    """Payloads carry raw newlines, nulls and 2000-character truncation
    padding; a screen line must not."""
    out = (str(text).replace('\r', '\\r').replace('\n', '\\n')
           .replace('\t', '\\t').replace('\x00', '\\0'))
    if len(out) > 220:
        out = out[:110] + ' ...[%d chars]... ' % (len(out) - 190) + out[-80:]
    return out


def dedupe(findings):
    """One finding per injection point, keeping the strongest technique.

    The weaker proofs are not thrown away: a chain finding that supersedes a
    read finding still wants the read's file list, because "it executes code
    *and* it reads /etc/shadow" is one report, not two.
    """
    best = {}
    order = []
    for finding in findings:
        key = finding.key()
        if key not in best:
            best[key] = finding
            order.append(key)
            continue
        current = best[key]
        if STRENGTH.get(finding.technique, 9) < STRENGTH.get(current.technique, 9):
            winner, loser = finding, current
        else:
            winner, loser = current, finding
        winner.extra.setdefault('also_confirmed', [])
        if loser.label not in winner.extra['also_confirmed']:
            winner.extra['also_confirmed'].append(loser.label)
        for path in loser.files:
            if path not in winner.files:
                winner.files.append(path)
        for field in ('credentials', 'escalation'):
            merged = list(winner.extra.get(field) or [])
            for item in (loser.extra.get(field) or []):
                if item not in merged:
                    merged.append(item)
            if merged:
                winner.extra[field] = merged
        for field in ('os_family', 'language', 'sink'):
            if not getattr(winner, field, None) and getattr(loser, field, None):
                setattr(winner, field, getattr(loser, field))
        # The concatenation is a fact about the endpoint, not about the
        # technique that happened to win.  The report's Description prints it
        # ("it prepends X and appends Y"), so losing it when a chain finding
        # supersedes a read finding would quietly drop the most useful
        # sentence in the write-up.
        for field in ('prefix', 'suffix', 'script', 'script_line'):
            if not winner.extra.get(field) and loser.extra.get(field):
                winner.extra[field] = loser.extra[field]
        best[key] = winner
    return [best[key] for key in order]


def sort(findings):
    return sorted(findings, key=lambda f: (STRENGTH.get(f.technique, 9),
                                           f.url, f.param))
