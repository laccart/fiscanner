"""HTTP transport: one scope-aware, rate-limited, retrying session per run.

Every request the tool makes goes through Requester.send(), so scope
enforcement, throttling, the time budget and request accounting cannot be
bypassed by a module.

`elapsed` is recorded for every request, and a retry never hides it. This
tool proves nothing from response time - a read either came back or it did
not - but the error oracle reads the *status* of a request that may take far
longer than an ordinary one, so the timeout is per call rather than global.
"""
import re
import threading
import time
from urllib.parse import (parse_qsl, quote, urlencode, urljoin, urlparse,
                          urlunparse)

import requests
import urllib3

from . import log
from .config import STATIC_EXT, TimeBudgetExceeded
from .waf import looks_blocked

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

# Consecutive transport failures after which retrying wastes the scan's time.
_DEAD_AFTER = 10

# Characters that must never reach a request line unencoded.  Checked only on
# the path that sends a URL verbatim - see `Requester._raw_send`.
_UNSAFE_IN_URL = re.compile(r'[\s\x00-\x20\x7f]')


class RateLimiter:
    """Token-bucket-ish limiter: at most `rate` requests per second."""

    def __init__(self, rate):
        self.interval = (1.0 / rate) if rate and rate > 0 else 0.0
        self._lock = threading.Lock()
        self._next = 0.0

    def wait(self):
        if not self.interval:
            return
        with self._lock:
            now = time.monotonic()
            if now < self._next:
                time.sleep(self._next - now)
                now = time.monotonic()
            self._next = now + self.interval


class Reply:
    """One response, plus what the confirmation gate needs to judge it.

    `elapsed` is wall time for the request alone - the rate limiter's sleep is
    taken before the clock starts - and `blocked` says whether the edge or
    the application answered.
    """

    __slots__ = ('status', 'text', 'headers', 'url', 'elapsed', 'ok',
                 'error', 'length', 'reason', 'sent', 'clean', 'blocked')

    def __init__(self, response=None, elapsed=0.0, error=None):
        self.error = error
        self.elapsed = elapsed
        # Set by the engine when the edge - not the application - produced this
        # response.  A block page is not evidence: it is a different page for
        # reasons that have nothing to do with the statement, and comparing it
        # against the baseline manufactures exactly the true/false split the
        # boolean techniques are looking for.  See `Baseline.usable()`.
        self.blocked = False
        # The value this request carried, and the body with that value blanked
        # out.  A page that prints the parameter back changes on every payload
        # for reasons that have nothing to do with the file, so the
        # comparator reads the blanked form.  Filled in by the engine, which is
        # the layer that knows what it sent.
        self.sent = ''
        self.clean = None
        if response is None:
            self.status = 0
            self.text = ''
            self.headers = {}
            self.url = ''
            self.ok = False
            self.length = 0
            self.reason = ''
            return
        self.status = response.status_code
        try:
            self.text = response.text or ''
        except Exception:
            self.text = ''
        self.headers = dict(response.headers)
        self.url = response.url
        self.ok = True
        self.length = len(self.text)
        self.reason = response.reason or ''

    def __bool__(self):
        return self.ok


class Requester:
    def __init__(self, settings, scope):
        self.s = settings
        self.scope = scope
        self.limiter = RateLimiter(settings.rate)
        self.session = requests.Session()
        self.session.headers.update(settings.headers)
        self.session.max_redirects = 5
        if settings.cookies:
            self.session.cookies.update(settings.cookies)
        if settings.proxy:
            self.session.proxies = {'http': settings.proxy, 'https': settings.proxy}
        adapter = requests.adapters.HTTPAdapter(
            pool_connections=max(8, settings.threads),
            pool_maxsize=max(8, settings.threads * 2), max_retries=0)
        self.session.mount('http://', adapter)
        self.session.mount('https://', adapter)

        self.count = 0
        self.blocked = 0          # refused by the scope guard
        self.edge_blocks = 0      # answered by the edge, not the application
        self.errors = 0
        self.dead_streak = 0
        self.written = set()          # pages this scan has POSTed to
        self._lock = threading.Lock()

    # ------------------------------------------------------------------ io --
    def send(self, url, params=None, data=None, json_body=None, method='GET',
             headers=None, cookies=None, allow_redirects=True, retries=None,
             timeout=None, exact=False):
        """Perform one request.  Always returns a Reply, never raises for HTTP."""
        if not self.scope.allows(url):
            self.scope.reject(url)
            with self._lock:
                self.blocked += 1
            log.debug('out of scope, refused: %s' % url)
            return Reply(error='out-of-scope')

        stop = getattr(self.s, 'stop', None)
        if stop is not None and stop.is_set():
            # The operator ended this target.  Returning a dead reply rather
            # than raising lets every engine unwind through its normal "no
            # usable response" path, which is what makes Ctrl+C move to the
            # next target in under a second.
            return Reply(error='aborted')

        deadline = getattr(self.s, 'deadline', None)
        if deadline is not None:
            deadline.check('http %s' % url[:60])
        if self.s.max_requests and self.count >= self.s.max_requests:
            raise TimeBudgetExceeded('request budget')
        if self.dead_streak >= _DEAD_AFTER:
            return Reply(error='host-dead')

        retries = self.s.retries if retries is None else retries
        request_headers = dict(headers or {})
        if self.s.random_agent:
            request_headers.setdefault('User-Agent', self.s.pick_agent())

        # The error oracle's memory-bomb chain can take far longer than an
        # ordinary request - that is what it is for - so the caller passes
        # its own timeout rather than inheriting the scan's.
        timeout = timeout or self.s.timeout

        last_error = None
        for attempt in range(retries + 1):
            self.limiter.wait()
            if self.s.delay:
                time.sleep(self.s.delay)
            started = time.monotonic()
            try:
                response = self._follow(
                    method.upper(), url, params=params, data=data,
                    json=json_body, headers=request_headers, cookies=cookies,
                    timeout=timeout, allow_redirects=allow_redirects,
                    verify=self.s.verify_tls, exact=exact)
                elapsed = time.monotonic() - started
                with self._lock:
                    self.count += 1
                    self.dead_streak = 0
                if method.upper() != 'GET':
                    self.written.add(strip_query(url))
                reply = Reply(response, elapsed)
                # Marked here rather than in the engine, because the engine is
                # not the only caller: the miner, the crawler and the
                # second-order pass all reach the network through this method,
                # and a gate that depends on which function you happened to
                # call is a gate with holes in it.  This judgement is the
                # baseline-free one - the engine relaxes it when it knows the
                # endpoint's normal answer is a blocking status.
                reply.blocked = looks_blocked(reply)
                if reply.blocked:
                    with self._lock:
                        self.edge_blocks += 1
                return reply
            except requests.exceptions.ReadTimeout:
                # A read timeout is data, not noise: the error oracle reads
                # one as PHP having died mid-request.  The caller decides.
                elapsed = time.monotonic() - started
                with self._lock:
                    self.count += 1
                last_error = 'timeout'
                log.debug('timeout after %.1fs: %s' % (elapsed, url[:90]))
                return Reply(error='timeout', elapsed=elapsed)
            except requests.exceptions.RequestException as exc:
                elapsed = time.monotonic() - started
                last_error = type(exc).__name__
                with self._lock:
                    self.count += 1
                    self.errors += 1
                log.debug('request failed (%s): %s' % (last_error, url[:90]))
                if attempt < retries:
                    time.sleep(0.4 * (attempt + 1))
                    continue
                with self._lock:
                    self.dead_streak += 1
                return Reply(error=last_error, elapsed=elapsed)
        return Reply(error=last_error)

    def _raw_send(self, method, url, **kw):
        """One request whose URL reaches the socket exactly as written.

        `requests` rewrites every URL it is given through `requote_uri`, and
        that rewrite is not cosmetic - it calls `unquote_unreserved`, which
        turns a percent-escape of any unreserved character back into the
        character itself.  Measured on the wire:

            ..%2f..%2fetc/passwd      ->  ..%2F..%2Fetc/passwd      (fine)
            %2e%2e%2f%2e%2e%2fetc/…   ->  ..%2F..%2Fetc%2Fpasswd    (!)
            ../../etc/pa%73swd        ->  ../../etc/passwd          (!)

        The second line is a whole defect class disappearing between the
        payload builder and the socket: "the dots percent-encoded" is the one
        spelling that survives a filter which strips ".." in a loop, and it
        was arriving as literal dots, indistinguishable from the plain
        traversal that had already been refused.  The third is why a filename
        could not be spelled around a WAF keyword rule at all.

        So the payload-carrying request is prepared and then has its URL put
        back to the string the builder produced.  urllib3 still upper-cases
        the hex digits of a well-formed escape, which no decoder cares about;
        what matters is that the escape is still an escape when it arrives.

        Only used where this tool built the query string itself.  A URL that
        came off a page still goes through the normal path, because there the
        rewriting is the correct behaviour.
        """
        # Putting the URL back means this tool, and not `requests`, is now
        # what stands between a payload and the request line.  A space or a
        # newline in there would not be a traversal spelling - it would be a
        # second request, smuggled into the first, sent to a host somebody
        # authorised for a file-inclusion scan and nothing else.  Anything
        # `encode_payload` should already have encoded is therefore a bug in
        # the builder, and it is refused here rather than sent.
        if _UNSAFE_IN_URL.search(url):
            log.debug('refusing to send a URL with whitespace or control '
                      'characters in it: %r' % url[:120])
            raise requests.exceptions.InvalidURL(
                'payload URL contains a character that cannot be sent raw')
        request = requests.Request(
            method=method.upper(), url=url, headers=kw.get('headers'),
            data=kw.get('data'), json=kw.get('json'),
            cookies=kw.get('cookies'))
        prepared = self.session.prepare_request(request)
        prepared.url = url
        environment = self.session.merge_environment_settings(
            prepared.url, self.session.proxies, None, kw.get('verify', True),
            None)
        return self.session.send(prepared, timeout=kw.get('timeout'),
                                 allow_redirects=False, **environment)

    def _dispatch(self, method, url, exact=False, **kw):
        """One request, byte-exact or ordinary."""
        # `params` is a dict `requests` would append to the URL, so there is
        # no builder-written string to protect and nothing to put back.
        if exact and not kw.get('params'):
            return self._raw_send(method, url, **kw)
        return self.session.request(method, url, allow_redirects=False, **kw)

    def _follow(self, method, url, allow_redirects=True, exact=False, **kw):
        """Send one request, following redirects *through the scope guard*.

        `requests` follows redirects itself, and that is a hole this tool
        cannot have: the guard is checked once, before the first request, and
        a 302 to another host then carries the payload there anyway.  A target
        that redirects off-site - deliberately or through an open redirect an
        attacker controls - would make this scanner deliver its payloads to
        somebody who never agreed to be tested.  That is worse than any false
        positive, so every hop is checked, and a hop that leaves scope is not
        taken: the redirect response itself is returned, and the caller sees a
        3xx rather than somebody else's page.
        """
        response = self._dispatch(method, url, exact=exact, **kw)
        if not allow_redirects:
            return response

        # The body and the query belong to the first request only; a redirect
        # carries its own URL, and re-sending the body would repeat a POST.
        kw.pop('params', None)
        hops = 0
        while response.is_redirect and hops < self.session.max_redirects:
            location = response.headers.get('Location')
            if not location:
                break
            destination = urljoin(response.url, location)
            if not self.scope.allows(destination):
                self.scope.reject(destination)
                with self._lock:
                    self.blocked += 1
                log.debug('redirect out of scope, not followed: %s -> %s'
                          % (url[:60], destination[:80]))
                break
            if response.status_code in (301, 302, 303) and method != 'HEAD':
                # What a browser does, and what `requests` does: the method
                # becomes GET and the body is dropped.
                method = 'GET'
                kw.pop('data', None)
                kw.pop('json', None)
            response = self.session.request(method, destination,
                                            allow_redirects=False, **kw)
            hops += 1
        return response

    # --------------------------------------------------------------- helpers --
    def alive(self, url):
        """Is the target reachable at all?  Returns the Reply or None."""
        reply = self.send(url, allow_redirects=True)
        if not reply.ok:
            return None
        return reply


# ------------------------------------------------------------------- utils --
def strip_query(url):
    parsed = urlparse(url)
    return urlunparse((parsed.scheme, parsed.netloc, parsed.path, '', '', ''))


def normalise(url):
    """Canonical form used for de-duplication."""
    parsed = urlparse(url.strip())
    scheme = parsed.scheme or 'http'
    netloc = parsed.netloc.lower()
    if (scheme == 'http' and netloc.endswith(':80')) or \
       (scheme == 'https' and netloc.endswith(':443')):
        netloc = netloc.rsplit(':', 1)[0]
    path = parsed.path or '/'
    if len(path) > 1 and path.endswith('/'):
        path = path[:-1]
    query = urlencode(sorted(parse_qsl(parsed.query, keep_blank_values=True)))
    return urlunparse((scheme, netloc, path, '', query, ''))


def is_static(url):
    path = urlparse(url).path
    if '.' not in path.rsplit('/', 1)[-1]:
        return False
    ext = path.rsplit('.', 1)[-1].lower()
    return ext in STATIC_EXT


def add_scheme(target):
    if target.startswith(('http://', 'https://')):
        return target
    return 'https://' + target.lstrip('/')


_CONTENT_TYPE = re.compile(r'^\s*([^;]+)')


def content_type(reply):
    raw = (reply.headers or {}).get('Content-Type', '')
    match = _CONTENT_TYPE.match(raw)
    return (match.group(1).strip().lower() if match else '')


# Characters left exactly as the payload wrote them.  `%` is the important
# one and the reason this function exists: `urlencode` would turn the `%252f`
# of a double-encoded traversal into `%25252f`, and the payload that arrives
# is then a different payload from the one the report claims was sent - one
# decode short of meaning anything.  Everything a path needs stays literal
# too, so that a traversal is readable in the report and reproducible by hand.
_PAYLOAD_SAFE = "%/\\:.~!$'()*,;=@-_"


def encode_payload(value):
    """Percent-encode a payload for a query string, query-safely and no more.

    What is encoded: the delimiters that would end the value or start another
    parameter (`&`, `#`, `?`), space, `+` (which a form decoder reads as a
    space), and anything non-printable.  What is not: the percent signs,
    slashes, backslashes and dots the payload is made of.
    """
    return quote(str(value), safe=_PAYLOAD_SAFE)


def query_string(params, injected=None):
    """Build a query string, encoding the injected value ourselves.

    Every other parameter goes through the ordinary encoder; only the one
    being tested is passed through `encode_payload`.
    """
    parts = []
    for name, value in params.items():
        key = quote(str(name), safe='')
        if injected is not None and name == injected:
            parts.append('%s=%s' % (key, encode_payload(value)))
        else:
            parts.append('%s=%s' % (key, quote(str(value), safe='~-._')))
    return '&'.join(parts)


# urllib3 resolves dot segments in a URL *path* before the request is sent,
# so a literal "../" in a path payload never leaves the machine (verified:
# "/a/../../etc/passwd" goes out as "/etc/passwd").  Percent-encoding the
# separator survives that and still arrives as a traversal, because it is the
# server that decodes it.
def encode_path_payload(value):
    text = str(value)
    if '../' in text or '..\\' in text:
        text = text.replace('../', '..%2f').replace('..\\', '..%5c')
    return quote(text, safe=_PAYLOAD_SAFE)
