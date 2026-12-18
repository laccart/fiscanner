"""Hidden parameter mining - Arjun's algorithm, re-implemented.

Send a large chunk of candidate names at once.  If the response is not the
response the endpoint gives to names it does not know, *something* in that
chunk was recognised; split the chunk and repeat.  A few dozen requests cover
a wordlist of tens of thousands, and the binary search names the parameter
rather than just proving one exists.

The parts that matter for accuracy:

  * the reference is a request carrying random names, not a clean request, so
    "the app dislikes unknown parameters" cannot look like a discovery;
  * every hit is re-tested on its own, twice, before it is believed;
  * a name whose *value* comes back in the body is kept even when the page is
    otherwise identical - reflection is recognition.
"""
import os
import random
import string

from . import log
from .anomaly import Baseline
from .config import NOISE_PARAMS, TimeBudgetExceeded, token
from .targets import BODY, QUERY

_DB_DIR = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), 'db')
WORDLISTS = {
    'small': os.path.join(_DB_DIR, 'params-small.txt'),
    'medium': os.path.join(_DB_DIR, 'params-medium.txt'),
    'large': os.path.join(_DB_DIR, 'params-large.txt'),
}


def load_wordlist(path_or_size='small'):
    # `--wordlist-size none` is a deliberate choice, not a missing file: it
    # used to fall through to the open() below, print "wordlist unavailable"
    # about a file nobody asked for, and load the small list anyway.
    if path_or_size in (None, '', 'none'):
        return []
    path = WORDLISTS.get(path_or_size, path_or_size)
    try:
        with open(path, encoding='utf-8', errors='ignore') as handle:
            names = [line.strip() for line in handle if line.strip()]
    except OSError as exc:
        log.warn('wordlist unavailable (%s), falling back to the built-in small list' % exc)
        with open(WORDLISTS['small'], encoding='utf-8', errors='ignore') as handle:
            names = [line.strip() for line in handle if line.strip()]
    return [name for name in names if name.lower() not in NOISE_PARAMS]


def _junk(count):
    return ['%s%s' % (''.join(random.choice(string.ascii_lowercase) for _ in range(4)),
                      random.randint(100, 999)) for _ in range(count)]


class Miner:
    """One endpoint's worth of parameter mining."""

    def __init__(self, requester, settings):
        self.req = requester
        self.s = settings
        self.value_len = 6

    # ------------------------------------------------------------ requests --
    def _send(self, url, names, method='GET', place=QUERY, base=None):
        values = {name: token(self.value_len) for name in names}
        payload = dict(base or {})
        payload.update(values)
        if place == BODY or method != 'GET':
            return self.req.send(url, data=payload, method=method), values
        return self.req.send(url, params=payload, method='GET'), values

    # ---------------------------------------------------------------- mine --
    def mine(self, url, wordlist, method='GET', place=QUERY, base=None,
             chunk_size=None):
        """Names the endpoint recognises.  Returns a list of (name, why)."""
        chunk_size = chunk_size or self.s.chunk_size
        base = base or {}

        reference = []
        for _ in range(2):
            reply, _ = self._send(url, _junk(3), method, place, base)
            if not reply or not reply.ok:
                log.verbose('mining skipped, endpoint did not answer: %s' % url)
                return []
            reference.append(reply)
        noisy_reply, _ = self._send(url, _junk(chunk_size // 4 or 4), method, place, base)
        baseline = Baseline(reference, noisy_reply)

        if baseline.volatile:
            log.verbose('mining skipped, response is not stable enough: %s' % url)
            return []
        if noisy_reply and noisy_reply.ok and not baseline.matches(noisy_reply):
            # The endpoint reacts to unknown names as such.  Chunked mining
            # would report the whole wordlist; single-name mode is the only
            # honest option, and it is too expensive for a large list.
            # One name per request is the only honest mode here, and it is
            # expensive, so it is spent on the head of the list - which the
            # caller has already ordered by how much each name suggests a
            # filename (see `rank.name_interest`).
            log.verbose('endpoint reacts to unknown parameters, chunked mining '
                        'disabled - testing the %d most promising names one at '
                        'a time: %s' % (min(120, len(wordlist)), url))
            wordlist = wordlist[:120]
            chunk_size = 1

        found = []
        try:
            chunks = [wordlist[i:i + chunk_size]
                      for i in range(0, len(wordlist), chunk_size)]
            for chunk in chunks:
                found += self._search(url, chunk, baseline, method, place, base)
        except TimeBudgetExceeded:
            log.verbose('mining stopped: time budget')

        confirmed = []
        for name in found:
            why = self._confirm(url, name, baseline, method, place, base)
            if why:
                confirmed.append((name, why))
        if confirmed:
            log.verbose('mined %d hidden parameter(s) on %s: %s'
                     % (len(confirmed), url, ', '.join(n for n, _ in confirmed)))
        return confirmed

    def _search(self, url, chunk, baseline, method, place, base):
        """Binary search for the recognised names inside one chunk."""
        if not chunk:
            return []
        reply, values = self._send(url, chunk, method, place, base)
        if not reply or not reply.ok:
            return []

        reflected = [name for name, value in values.items() if value in reply.text]
        if baseline.matches(reply) and not reflected:
            return []
        if len(chunk) == 1:
            return list(chunk)
        if reflected and len(reflected) < len(chunk):
            # The body named the winners; no need to keep splitting.
            return reflected

        middle = len(chunk) // 2
        return (self._search(url, chunk[:middle], baseline, method, place, base) +
                self._search(url, chunk[middle:], baseline, method, place, base))

    def _confirm(self, url, name, baseline, method, place, base):
        """Re-test one name alone.  Returns the reason, or '' to drop it."""
        hits = []
        for _ in range(2):
            reply, values = self._send(url, [name], method, place, base)
            if not reply or not reply.ok:
                return ''
            value = values[name]
            if value in reply.text:
                hits.append('value reflected in the response')
            elif not baseline.matches(reply):
                hits.append('response differs from the unknown-parameter baseline')
            else:
                return ''
        # A control name of the same length must *not* reproduce it.
        control_name = token(len(name)) if len(name) > 3 else token(4)
        reply, values = self._send(url, [control_name], method, place, base)
        if reply and reply.ok:
            value = values[control_name]
            if value in reply.text or not baseline.matches(reply):
                return ''
        return hits[0]
