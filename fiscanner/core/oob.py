"""The remote-inclusion listener.

Remote file inclusion cannot be proven from the response alone.  A server
that fetches `http://evil/x.php` and prints nothing looks exactly like a
server that ignored the value, so the only honest confirmation is a request
arriving somewhere only this scan knows about.

So this module is a very small HTTP server that hands out one URL per
injection point and records who asks for it.  Two different things can then
be proven, and they are not the same finding:

  * a request reaches the listener  -> the target fetched an attacker-chosen
    URL. That is server-side request forgery, and it is all that can be
    claimed when `allow_url_include` is off.

  * the marker inside the served file comes back in the target's own response
    -> PHP executed the file it fetched. That is remote code execution.

The file served is PHP that echoes a random marker and nothing else.  It is
not a shell, it takes no parameters, and a second request for the same URL
gets the same four-line file - there is nothing here for somebody else to
find and abuse later.

The listener has to be reachable *from the target*, which usually means a
public address and a port that is open.  `--rfi-listen` binds it and
`--rfi-url` says what the target should be told to fetch, because behind NAT
those two are not the same string.
"""
import re
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from . import log
from .config import token


class Slot:
    """One generated URL, and what came back to it."""

    def __init__(self, base_url, name, marker):
        self.name = name
        self.marker = marker
        self.url = '%s/%s.php' % (base_url.rstrip('/'), name)
        self.hits = 0
        self.first_seen = None
        self.peers = []
        self.agents = []
        self.event = threading.Event()

    def record(self, peer, agent):
        self.hits += 1
        if self.first_seen is None:
            self.first_seen = time.strftime('%Y-%m-%d %H:%M:%S')
        if peer and peer not in self.peers:
            self.peers.append(peer)
        if agent and agent not in self.agents:
            self.agents.append(agent)
        self.event.set()


_NAME = re.compile(r'^/([a-z0-9]{6,40})\.php$')


class _Handler(BaseHTTPRequestHandler):
    server_version = 'nginx'
    sys_version = ''
    collector = None                      # set on the server instance

    def do_GET(self):                     # noqa: N802 - stdlib naming
        self._serve()

    def do_POST(self):                    # noqa: N802
        self._serve()

    def do_HEAD(self):                    # noqa: N802
        self._serve(body=False)

    def _serve(self, body=True):
        collector = getattr(self.server, 'collector', None)
        match = _NAME.match(self.path.split('?', 1)[0])
        slot = None
        if collector is not None and match:
            slot = collector.claim(match.group(1),
                                   self.client_address[0],
                                   self.headers.get('User-Agent', ''))
        if slot is None:
            self.send_response(404)
            self.send_header('Content-Length', '0')
            self.end_headers()
            return
        payload = ("<?=%r;?>\n" % slot.marker).replace('"', "'").encode()
        self.send_response(200)
        self.send_header('Content-Type', 'text/plain; charset=utf-8')
        self.send_header('Content-Length', str(len(payload)))
        self.end_headers()
        if body:
            self.wfile.write(payload)

    def log_message(self, fmt, *args):    # keep the stdlib off stderr
        log.debug('rfi listener: %s' % (fmt % args))


class Collector:
    """Hands out URLs and answers "was it fetched?"."""

    def __init__(self, bind='0.0.0.0:8000', public_url=None):
        self.host, self.port = _split(bind)
        self.public_url = (public_url or 'http://%s:%d'
                           % (self.host if self.host not in ('0.0.0.0', '::')
                              else '127.0.0.1', self.port)).rstrip('/')
        self._slots = {}
        self._by_target = {}
        self._lock = threading.Lock()
        self._server = None
        self._thread = None

    # ------------------------------------------------------------ lifecycle --
    def start(self):
        server = ThreadingHTTPServer((self.host, self.port), _Handler)
        server.collector = self
        server.daemon_threads = True
        self._server = server
        self._thread = threading.Thread(target=server.serve_forever,
                                        kwargs={'poll_interval': 0.2},
                                        daemon=True)
        self._thread.start()
        log.verbose('rfi listener on %s:%d, targets will be told to fetch %s'
                    % (self.host, self.port, self.public_url))
        return self

    def stop(self):
        if self._server is not None:
            try:
                self._server.shutdown()
                self._server.server_close()
            except Exception:                              # pragma: no cover
                pass
            self._server = None

    def __enter__(self):
        return self.start()

    def __exit__(self, *_exc):
        self.stop()

    # ---------------------------------------------------------------- slots --
    def slot(self, key, fresh=False):
        """The URL for one injection point.

        The same point gets the same URL until `fresh` is asked for, so a
        confirmation can be repeated against a URL that has never been
        fetched before.
        """
        with self._lock:
            if not fresh and key in self._by_target:
                return self._by_target[key]
            name = token(12)
            slot = Slot(self.public_url, name, 'fis' + token(9))
            self._slots[name] = slot
            self._by_target[key] = slot
            return slot

    def claim(self, name, peer, agent):
        with self._lock:
            slot = self._slots.get(name)
        if slot is None:
            return None
        slot.record(peer, agent)
        log.verbose('rfi listener: %s fetched %s' % (peer, slot.url))
        return slot

    def wait(self, slot, seconds=5):
        """Did anything fetch this URL within `seconds`?"""
        if slot.event.wait(timeout=max(0.0, seconds)):
            return True
        return slot.hits > 0

    def summary(self):
        with self._lock:
            hit = [s for s in self._slots.values() if s.hits]
        return {'url': self.public_url, 'slots': len(self._slots),
                'fetched': len(hit)}


def _split(bind):
    text = str(bind or '').strip()
    if not text:
        return '0.0.0.0', 8000
    if text.isdigit():
        return '0.0.0.0', int(text)
    if ']' in text:                       # [::]:8000
        host, _, port = text.rpartition(':')
        return host.strip('[]'), int(port or 8000)
    host, _, port = text.rpartition(':')
    if not host:
        return '0.0.0.0', int(port or 8000)
    return host, int(port or 8000)
