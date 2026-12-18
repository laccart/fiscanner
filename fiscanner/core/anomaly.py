"""Telling "the response changed" apart from "the page moves on its own".

Arjun's insight is the base: learn what two identical requests already differ
in, and only treat the leftovers as signal.  That noise floor is what makes
"the page changed" a usable statement at all - without it the choice is
between a percentage threshold that swallows a three-line file in a
hundred-line page and an exact match no real page ever satisfies.

Nothing here decides a finding.  It answers one question - "is this the page
this endpoint returns when nothing is wrong?" - and the gates in `engine.py`
build arguments out of the answer.  This tool makes no claim about response
*time*; the timing statistics a SQLi or command-injection scanner needs were
removed, because carrying them implies a technique that does not exist here.
"""
import difflib
import re
from html import escape
from urllib.parse import quote as url_quote, quote_plus

from .payloads import match_errors

# Values that change on every render and would otherwise make a stable page
# look unstable: csrf tokens, request ids, timestamps, cache busters.
_VOLATILE = re.compile(
    r'(?:[0-9a-f]{16,}|\b\d{9,}\b|\b[A-Za-z0-9_-]{20,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}'
    r'|\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}'
    r'|\b\d{1,2}:\d{2}:\d{2}\b)', re.I)

_TAGS = re.compile(r'<[^>]{0,400}>')
_SPACE = re.compile(r'[ \t\r\f\v]+')


def normalise(text):
    """Strip the parts of a body that differ between two identical requests."""
    if not text:
        return ''
    text = _VOLATILE.sub('#', text)
    text = _SPACE.sub(' ', text)
    return text


def lines_of(text):
    return [line.strip() for line in normalise(text).split('\n') if line.strip()]


# The value blanked out of the body before anything is compared.  It has to be
# a string no page contains and no regex here touches.
_ECHO = '@fiscanner-value@'


def _echo_forms(value):
    """The spellings a reflected value can take in a response body."""
    text = str(value)
    forms = {text, escape(text, quote=True), escape(text, quote=False),
             quote_plus(text), url_quote(text),
             text.replace("'", '&apos;').replace('"', '&quot;'),
             text.replace('<', '&lt;').replace('>', '&gt;')}
    return sorted((form for form in forms if len(form) >= 3), key=len, reverse=True)


def echoless(reply, extra=()):
    """The response body with the tested value blanked out.

    An application that prints the parameter back - a hidden input, a
    `selectedCategory = "..."` line, a breadcrumb - changes those lines for
    every payload, whatever the file function did.  Compared raw, that reflection is
    indistinguishable from a real difference: it makes an inert endpoint look
    reactive, and it hides a true/false split behind two lines that always
    differ.  Blanking it leaves only what the *statement* produced.

    Both the value this request sent and the endpoint's original value are
    blanked, and that symmetry is the whole point.  The payload is built out of
    the original value, so a page that renders the value as data - a product
    named "widget" found by `q=widget` - carries the original in every response
    while the baseline carries it too; blanking one and not the other would
    make every payload look like a changed page.

    Values shorter than three characters are left alone: blanking "1" would
    rewrite the page.
    """
    if reply is None:
        return ''
    text = getattr(reply, 'text', '') or ''
    values = [str(v) for v in [getattr(reply, 'sent', '')] + list(extra)
              if v and len(str(v)) >= 3]
    if not values:
        return text
    key = tuple(sorted(set(values)))
    cached = getattr(reply, 'clean', None)
    if cached and cached[0] == key:
        return cached[1]
    forms = set()
    for value in values:
        forms.update(_echo_forms(value))
    for form in sorted(forms, key=len, reverse=True):
        text = text.replace(form, _ECHO)
    try:
        reply.clean = (key, text)
    except Exception:                                # pragma: no cover
        pass
    return text


_MAX_STABLE_LINES = 400


def _sample(lines):
    if len(lines) <= _MAX_STABLE_LINES:
        return set(lines)
    ordered = sorted(lines)
    stride = len(ordered) / float(_MAX_STABLE_LINES)
    return {ordered[int(index * stride)] for index in range(_MAX_STABLE_LINES)}


def usable(reply):
    """Is this response the application's answer, and therefore evidence?

    Everything in this module answers "are these two pages different?", and
    the honest answer for a WAF block page is "that is not one of this
    endpoint's pages at all".  An edge that drops one request in thirty -
    Akamai scoring a client mid-scan, a rate limiter, a bot check - hands the
    comparator two genuinely different bodies whenever a payload lands on one
    side of the flip and its control on the other.  That is a true/false split
    with no file function anywhere near it, and it reproduces often enough to pass
    a repeat check.

    The engine sets `blocked` (see `waf.looks_blocked`); this is the single
    place every comparison reads it, so no technique can forget to ask.
    """
    return bool(reply) and reply.ok and not getattr(reply, 'blocked', False)


class Baseline:
    """What the endpoint looks like when nothing is wrong with it.

    Built from at least two identical requests plus one request carrying a
    harmless but *different* value.  That third sample is what stops the most
    common false positive in this class: an application that renders a
    different page for every unknown value, so that any payload "changes the
    response" without a file being read at all.
    """

    def __init__(self, replies, junk_reply=None):
        # A block page never describes the endpoint, so it cannot calibrate it
        # either: a baseline built from one would make the *application's* own
        # page look like the anomaly, inverting every later comparison.
        self.replies = [r for r in replies if usable(r)]
        self.junk = junk_reply if usable(junk_reply) else None
        self.ok = len(self.replies) >= 1

        if not self.ok:
            self.status = 0
            self.stable_lines = set()
            self.noise_lines = 0
            self.length_noise = 0
            self.length = 0
            self.volatile = True
            self.times = []
            self.errors = set()
            self.junk_differs = False
            self.base_value = ''
            self.text = ''
            return

        first = self.replies[0]
        # The value the endpoint was calibrated with.  Every payload is built
        # out of it, so it is blanked from every response, including this one.
        self.base_value = str(getattr(first, 'sent', '') or '')
        self.status = first.status
        self.text = self.body(first)
        self.length = len(self.text)
        self.times = [r.elapsed for r in self.replies if r.elapsed]

        line_sets = [set(lines_of(self.body(r))) for r in self.replies]
        stable = set.intersection(*line_sets) if line_sets else set()

        # How many lines this page moves by on its own, measured between two
        # identical requests.  Every later comparison is read against this
        # number: a difference inside the page's own noise is not a difference,
        # and one outside it is.  Without it the choice is between a percentage
        # threshold that swallows a three-line result set in a hundred-line
        # page, and an exact match that no real page ever satisfies.
        noise = 0
        for earlier, later in zip(line_sets, line_sets[1:]):
            noise = max(noise, len(earlier ^ later) // 2)
        widest = max((len(s) for s in line_sets), default=0)
        # A page whose two identical renders share less than half their lines
        # cannot support a content-difference argument at all.
        self.volatile = bool(widest) and (len(stable) / widest) < 0.5
        self.status_stable = len({r.status for r in self.replies}) == 1
        # Two identical requests that do not even agree on the status code are
        # not a page this tool can argue about by content.
        self.volatile = self.volatile or not self.status_stable
        self.stable_lines = _sample(stable)
        # The comparisons run against the sampled set, so the noise has to be
        # counted in the same units.
        if stable and len(self.stable_lines) < len(stable):
            noise = int(noise * len(self.stable_lines) / float(len(stable)))
        self.noise_lines = min(noise, max(1, len(self.stable_lines) // 20))
        # The same idea for size: how far the body moves between two identical
        # requests.  A response that grew far past that is not this page any
        # more, which is how an OR tautology - whose whole effect is *more*
        # rows - is told apart from the original.
        sizes = [len(self.body(r)) for r in self.replies]
        self.length_noise = max(sizes) - min(sizes) if len(sizes) > 1 else 0

        # Sink complaints already on the page belong to the page, not to
        # us: a framework that prints "failed to open stream" in its own
        # footer must never make a payload look like it caused one.
        self.errors = {(language, snippet[:40]) for language, _, snippet
                       in match_errors(first.text or '')}

        # Does a harmless different value already move the page?  If it does,
        # content diffs stay usable but need the *junk* response as the
        # reference instead of the original one.
        #
        # Asked with the same comparator every other decision in this scanner
        # uses - which stable lines survived - so that "the page reacts to the
        # value" and "the payload changed the page" cannot be answered by two
        # different measurements.  A length-only difference (a nonce, a
        # rotating banner) is not a reaction.
        self.junk_differs = False
        if self.junk is not None:
            self.junk_differs = self.differ(self.replies[0], self.junk)

    # ---------------------------------------------------------- comparison --
    def body(self, reply):
        """The response as this baseline compares it: reflections blanked."""
        return echoless(reply, (self.base_value,))

    def ratio(self, reply):
        """0..1 similarity of a response against the stable baseline."""
        if not usable(reply):
            return 0.0
        body = self.body(reply)
        if len(self.stable_lines) >= 8:
            present = sum(1 for line in self.stable_lines if line in body)
            return present / float(len(self.stable_lines))
        # Short or single-line bodies (JSON APIs): fall back to a text diff.
        return difflib.SequenceMatcher(
            None, normalise(self.text)[:20000], normalise(body)[:20000]
        ).ratio()

    def matches(self, reply, threshold=0.97):
        """Is this the page the endpoint returns when nothing is wrong?

        The same question as `differ()`, asked the other way round, and it is
        answered by the same measurement, or the engine could hold both "this
        is the original page" and "this page changed" about one response.  That
        contradiction is not theoretical: a catalogue page that lost three of
        its hundred-and-fifteen stable lines is 97% similar - a match under a
        ratio threshold - while every line carrying a *result row* is gone.  So
        the test is how many stable lines are missing, against how many this
        page drops on its own.
        """
        if not usable(reply):
            return False
        if reply.status != self.status:
            return False
        missing = len(self.stable_lines) - len(self.signature(reply)[1])
        if missing > self.noise_lines:
            return False
        # Missing lines answer "did anything disappear?".  An OR tautology
        # takes nothing away - it *adds* every row in the table - so the size
        # of the body has to be read too, against how much this page moves on
        # its own.
        grown = abs(len(self.body(reply)) - self.length)
        if grown > max(256, self.length_noise * 3, self.length * 0.05):
            return False
        return self.ratio(reply) >= threshold

    def signature(self, reply):
        """Which of the page's stable lines survived this response.

        Comparing two responses by raw text similarity does not work here: the
        difference between "row 1" and "row 2" is twenty characters in a
        thirty-kilobyte page, and every similarity threshold that tolerates a
        rotating banner also swallows that.  Comparing *which known lines are
        still there* keeps the small difference visible.
        """
        if not usable(reply):
            return (0, frozenset())
        body = self.body(reply)
        return (reply.status,
                frozenset(line for line in self.stable_lines if line in body))

    def differ(self, reply_a, reply_b):
        """Are these two responses different pages, as this endpoint counts it?

        Read against the page's own noise, so the answer agrees with
        `matches()`: a difference the endpoint produces between two identical
        requests is not evidence of anything.

        A blocked response is not a different page, it is no page: answering
        "yes, different" for it is how one dropped request in thirty becomes a
        confirmed boolean-blind injection.
        """
        if not (usable(reply_a) and usable(reply_b)):
            return False
        status_a, lines_a = self.signature(reply_a)
        status_b, lines_b = self.signature(reply_b)
        if status_a != status_b:
            return True
        if len(lines_a ^ lines_b) > self.noise_lines:
            return True
        return responses_differ(reply_a, reply_b, extra=(self.base_value,))

    def describe(self):
        return ('status=%s lines=%d volatile=%s junk_differs=%s'
                % (self.status, len(self.stable_lines), self.volatile,
                   self.junk_differs))


def responses_differ(reply_a, reply_b, threshold=0.97, extra=()):
    """Are two responses meaningfully different from each other?"""
    if not reply_a or not reply_b:
        return False
    if not reply_a.ok or not reply_b.ok:
        return False
    if reply_a.status != reply_b.status:
        return True
    ratio = difflib.SequenceMatcher(
        None, normalise(echoless(reply_a, extra))[:20000],
        normalise(echoless(reply_b, extra))[:20000]).ratio()
    return ratio < threshold
