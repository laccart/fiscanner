"""WAF detection and the bypass loop.

Two questions, kept separate on purpose:

    "is there a WAF?"      - a fingerprint, useful context for the report
    "was *this* blocked?"  - the only question the engines actually ask

The second one drives everything.  When a payload is blocked, the engine
re-sends it through the obfuscation set until one form gets through; if none
does, the parameter is dropped rather than reported on weaker evidence.  A
blocked payload is not a negative result and it is definitely not a finding.
"""
import json
import os
import re
import threading

from . import log
from .payloads import mutate

_DB = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                   'db', 'waf-signatures.json')

# Status codes a WAF picks when it drops a request.
_BLOCK_CODES = {403, 406, 419, 429, 456, 501, 503, 999}

# Body text that means "denied" in almost any product.
_BLOCK_TEXT = re.compile(
    r'(access denied|request (?:blocked|rejected|denied|unsuccessful)|'
    r'blocked by|security policy|malicious|forbidden by|not acceptable|'
    r'attack detected|firewall|incident id|ray id|reference #|'
    r'suspicious activity|waf|mod_security|modsecurity)', re.I)


def _load():
    try:
        with open(_DB, encoding='utf-8') as handle:
            return json.load(handle)
    except Exception:
        return {}


_SIGNATURES = _load()


class Detection:
    def __init__(self, name, evidence, confidence):
        self.name = name
        self.evidence = evidence
        self.confidence = confidence

    def __str__(self):
        return '%s (%s%% confidence)' % (self.name, self.confidence)


def fingerprint(reply):
    """Name the product in front of the app, if any signature matches."""
    if not reply or not reply.ok:
        return None
    headers = ' '.join('%s: %s' % (k, v) for k, v in (reply.headers or {}).items())
    body = reply.text or ''
    best = None
    for name, rules in _SIGNATURES.items():
        score, evidence = 0, []
        header_rule = rules.get('headers')
        if header_rule:
            try:
                if re.search(header_rule, headers, re.I):
                    score += 60
                    evidence.append('response header matches %s' % header_rule)
            except re.error:
                pass
        page_rule = rules.get('page')
        if page_rule:
            try:
                if re.search(page_rule, body, re.I):
                    score += 35
                    evidence.append('response body matches %s' % page_rule)
            except re.error:
                pass
        code_rule = rules.get('code')
        if code_rule and str(reply.status) == str(code_rule).strip():
            score += 10
            evidence.append('status %s' % reply.status)
        if score and (best is None or score > best.confidence):
            best = Detection(name, '; '.join(evidence), min(score, 99))
    return best


# A block page is a handful of lines of apology.  Above this the body is a
# real page that happens to use the word "firewall", and calling that a block
# would drop working endpoints.
_BLOCK_PAGE_BYTES = 4096


def looks_blocked(reply, baseline=None):
    """Did the edge stop this request?

    Deliberately conservative: a 403 the endpoint returns for everything is
    the endpoint's normal answer, and the baseline knows that.

    Two shapes count.  The obvious one is a blocking status code.  The other
    is a *collapsed* body - a page that answered in 134 KB now answering in
    486 bytes of "Access Denied" - which some edges serve under the endpoint's
    own status code, and which is the single most productive source of fake
    boolean splits: half a pair lands on the block page, the other half on the
    application, and the comparator reports "the page changed".
    """
    if reply is None:
        return False
    if not reply.ok:
        return False
    if baseline is not None and reply.status == baseline.status:
        # Same code as the clean request: this is the app, not a block page.
        # That holds for a blocking status too - an endpoint whose *normal*
        # answer is 403 answers 403 to everything, and calling that a block
        # sends every payload through the whole mutation set for nothing.
        if reply.status in _BLOCK_CODES and \
                abs(reply.length - baseline.length) > max(64, baseline.length * 0.1):
            return True
        return _collapsed_block(reply, baseline)
    if reply.status in _BLOCK_CODES:
        return True
    return _collapsed_block(reply, baseline)


def _collapsed_block(reply, baseline):
    """A short apology page where the endpoint normally serves a real one.

    Both halves are required.  "Short and says denied" on its own would call a
    genuinely small JSON error a block; "much smaller than the baseline" on its
    own would call an empty result set a block, and an empty result set is
    exactly what a true boolean-blind false condition looks like.
    """
    if reply.length > _BLOCK_PAGE_BYTES:
        return False
    if not _BLOCK_TEXT.search(reply.text or ''):
        return False
    if baseline is None:
        return True
    # The endpoint's own answer is this small too, so "small" says nothing.
    return baseline.length > _BLOCK_PAGE_BYTES


class Bypass:
    """Tracks blocking during a scan and re-shapes payloads that get stopped."""

    # After this many payloads have been mutated every which way without one
    # getting through, the edge is not being evaded by string tricks and
    # trying eighteen more forms per payload only burns the scan's budget.
    _GIVE_UP_AFTER = 3
    # The mutators are ordered by how often they work; the tail is rarely
    # worth eighteen extra requests on every blocked payload.
    _MAX_FORMS = 8

    def __init__(self, settings):
        self.s = settings
        self.attempts = 0
        self.blocks = 0
        self.working = None          # the mutator that got through last time
        self.failures = 0            # payloads no mutation got through
        self.tried = set()
        # One Bypass is shared by every worker thread's engine, and all four
        # fields above are read-modify-written from all of them.  Unlocked,
        # `failures` is the one that actually hurts: `succeeded()` zeroes it
        # and `exhausted()` increments it, so one thread's success silently
        # cancels another thread's failure count and the give-up threshold
        # trips - or fails to trip - on a mixture of unrelated parameters.
        self._lock = threading.Lock()

    @property
    def block_rate(self):
        return (self.blocks / self.attempts) if self.attempts else 0.0

    def note(self, blocked):
        with self._lock:
            self.attempts += 1
            if blocked:
                self.blocks += 1

    def forms(self, payload):
        """Payload variants to try, best guess first."""
        if self.s.skip_waf_bypass:
            return []
        with self._lock:
            working, failures = self.working, self.failures
        if working is None and failures >= self._GIVE_UP_AFTER:
            return []
        variants = list(mutate(payload))
        if working:
            # One mutator already worked on this target: try it first, and
            # keep the list short - the rest is a fallback, not a sweep.
            variants.sort(key=lambda item: 0 if item[0] == working else 1)
        return variants[:self._MAX_FORMS]

    def succeeded(self, mutator_name):
        with self._lock:
            self.failures = 0
            first_time = bool(mutator_name) and mutator_name != self.working
            if first_time:
                self.working = mutator_name
        if first_time:
            log.verbose('waf bypass: "%s" gets payloads through' % mutator_name)

    def exhausted(self):
        """No variant of the last payload got through."""
        with self._lock:
            self.failures += 1
            announce = (self.failures == self._GIVE_UP_AFTER
                        and self.working is None)
            failures = self.failures
        if announce:
            log.verbose('waf bypass: %d payloads blocked in every form - not '
                        'mutating any more on this target' % failures)

    def summary(self):
        with self._lock:
            if not self.attempts:
                return None
            return {
                'requests': self.attempts,
                'blocked': self.blocks,
                'block_rate': round(self.block_rate, 3),
                'working_mutator': self.working,
            }
