"""Reading a request the way you copied it out of Burp.

Right-click a request in Burp (or Caido, or ZAP), "Copy to file", point `-r`
at it, and the scan tests that exact request: the body, the query string, the
cookies and the headers - with the session, the content type and the custom
headers the application actually needs, which is usually the difference
between testing the endpoint and testing its login page.

Two conventions are honoured because everyone already has them in their
fingers:

  * `*` marks an injection point.  If the file contains any, they are the only
    points tested, anywhere they appear - path, body, header value.
  * the scheme is not in the file, so it is https unless the Host says :80 or
    the operator passes --scheme http.
"""
import json
import re
from urllib.parse import parse_qsl, urlparse, urlunparse

from . import log
from .config import NOISE_PARAMS
from .targets import (BODY, COOKIE, HEADER, XML, Target,
                      targets_from_json, targets_from_url)

# Headers that describe the transport rather than the application.  Injecting
# into these breaks the request instead of testing it.
_STRUCTURAL = {
    'host', 'content-length', 'connection', 'accept-encoding', 'transfer-encoding',
    'upgrade-insecure-requests', 'sec-fetch-dest', 'sec-fetch-mode',
    'sec-fetch-site', 'sec-fetch-user', 'sec-ch-ua', 'sec-ch-ua-mobile',
    'sec-ch-ua-platform', 'content-type', 'cookie', 'authorization',
    'proxy-authorization', 'if-none-match', 'if-modified-since', 'range',
}

# Headers worth injecting into even when they are not in the file, because
# they are read by logging and analytics code that nobody parameterises.
_ALWAYS_WORTH_IT = ['X-Forwarded-For', 'X-Real-IP', 'Referer', 'User-Agent']

_REQUEST_LINE = re.compile(r'^([A-Z]{3,10})\s+(\S+)\s+HTTP/[\d.]+\s*$')
_MARKER = '*'


class RawRequest:
    def __init__(self, method, path, headers, body, scheme='https'):
        self.method = method.upper()
        self.raw_path = path
        self.headers = headers
        # A trailing newline is the text editor's, not the application's:
        # left in, it becomes part of the last parameter's value.
        self.body = (body or '').rstrip('\r\n')
        self.host = headers.get('Host') or headers.get('host') or ''
        self.cookies = _parse_cookies(headers)
        self.content_type = (headers.get('Content-Type')
                             or headers.get('content-type') or '').lower()

        if self.host.endswith(':80') and scheme == 'https':
            scheme = 'http'
        host = self.host
        if path.lower().startswith('http'):
            parsed = urlparse(path)
            scheme, host, path = parsed.scheme, parsed.netloc, urlunparse(
                ('', '', parsed.path, parsed.params, parsed.query, ''))
        self.scheme = scheme
        self.url = '%s://%s%s' % (scheme, host, path if path.startswith('/')
                                  else '/' + path)

    # ------------------------------------------------------------- parsing --
    @classmethod
    def parse(cls, text, scheme='https'):
        text = text.replace('\r\n', '\n').lstrip('\n')
        if not text.strip():
            raise ValueError('the request file is empty')
        head, _, body = text.partition('\n\n')
        lines = [line for line in head.split('\n') if line.strip()]
        if not lines:
            raise ValueError('no request line found')

        match = _REQUEST_LINE.match(lines[0].strip())
        if not match:
            raise ValueError('first line is not an HTTP request line: %r'
                             % lines[0][:80])
        method, path = match.group(1), match.group(2)

        headers = {}
        for line in lines[1:]:
            if ':' not in line:
                continue
            name, value = line.split(':', 1)
            headers[name.strip()] = value.strip()
        if not (headers.get('Host') or headers.get('host')
                or path.lower().startswith('http')):
            raise ValueError('no Host header and no absolute URL in the '
                             'request line')
        return cls(method, path, headers, body, scheme)

    @classmethod
    def load(cls, path, scheme='https'):
        with open(path, encoding='utf-8', errors='replace') as handle:
            return cls.parse(handle.read(), scheme)

    # ------------------------------------------------------------- helpers --
    @property
    def marked(self):
        """Does the file use `*` to pin the injection points?"""
        return _MARKER in self.raw_path or _MARKER in self.body

    def base_headers(self):
        """Headers to send with every request, minus the ones requests owns."""
        return {name: value for name, value in self.headers.items()
                if name.lower() not in ('host', 'content-length',
                                        'connection', 'accept-encoding',
                                        'transfer-encoding', 'cookie')}

    def _body_pairs(self):
        return parse_qsl(self.body, keep_blank_values=True)

    def describe(self):
        return '%s %s (%s)' % (self.method, self.url,
                               self.content_type or 'no content type')

    # ------------------------------------------------------------- targets --
    def targets(self, test_headers=True, test_cookies=True):
        """Every injection point in this request."""
        if self.marked:
            return self._marked_targets()

        headers = self.base_headers()
        found = []

        # 1. query string
        for target in targets_from_url(self.url, source='raw'):
            target.method = self.method
            target.headers = dict(headers)
            target.cookies = dict(self.cookies)
            target.data = dict(self._body_pairs()) if self._is_form else {}
            found.append(target)

        # 2. body
        found += self._body_targets(headers)

        # 3. cookies - each one on its own
        if test_cookies:
            for name in self.cookies:
                if name.lower() in NOISE_PARAMS:
                    continue
                found.append(Target(self.url, name, self.cookies[name],
                                    self.method, COOKIE, headers=dict(headers),
                                    cookies=dict(self.cookies),
                                    data=self._form_data(),
                                    json_body=self._json_body(),
                                    content_type=self.content_type,
                                    source='raw'))

        # 4. headers - the ones in the file plus the usual suspects
        if test_headers:
            names = [name for name in headers if name.lower() not in _STRUCTURAL]
            for name in _ALWAYS_WORTH_IT:
                if name not in names and not any(n.lower() == name.lower()
                                                 for n in names):
                    names.append(name)
            for name in names:
                found.append(Target(self.url, name,
                                    headers.get(name, '1'), self.method, HEADER,
                                    headers=dict(headers),
                                    cookies=dict(self.cookies),
                                    data=self._form_data(),
                                    json_body=self._json_body(),
                                    content_type=self.content_type,
                                    source='raw'))
        return found

    @property
    def _is_form(self):
        return ('x-www-form-urlencoded' in self.content_type
                or (not self.content_type and '=' in self.body))

    def _form_data(self):
        return dict(self._body_pairs()) if self._is_form else {}

    def _json_body(self):
        if 'json' not in self.content_type:
            return None
        try:
            return json.loads(self.body)
        except ValueError:
            return None

    def _body_targets(self, headers):
        if not self.body.strip():
            return []
        found = []

        if 'multipart/form-data' in self.content_type:
            log.warn('multipart body: file upload fields are not tested by this '
                     'tool - mark a field with * to test it as raw text')
            return []

        document = self._json_body()
        if document is not None:
            for target in targets_from_json(self.url, document, self.method,
                                            headers, source='raw'):
                target.cookies = dict(self.cookies)
                found.append(target)
            return found

        if 'xml' in self.content_type or self.body.lstrip().startswith('<'):
            return self._xml_targets(headers)

        # Only a body that *is* a form is read as one.  `parse_qsl` is happy to
        # read anything: an opaque token, a JWT, a JSON document that failed to
        # parse all come back as a single parameter whose *name* is the whole
        # body and whose value is empty.  The scan then sends
        # `<the-whole-body>=<payload>`, which is not the request the endpoint
        # expects - so the point is silently never tested.
        if self._is_form:
            for name, value in self._body_pairs():
                if name.lower() in NOISE_PARAMS:
                    continue
                found.append(Target(self.url, name, value, self.method, BODY,
                                    data=dict(self._body_pairs()),
                                    headers=dict(headers),
                                    cookies=dict(self.cookies),
                                    content_type=self.content_type,
                                    source='raw'))
        if not found and self.body.strip():
            # An opaque body (raw JSON that did not parse, a token, a blob):
            # the whole body is one injection point.
            found.append(Target(self.url, 'body', self.body, self.method, XML,
                                data={'__raw__': '[INJECT]'},
                                headers=dict(headers),
                                cookies=dict(self.cookies),
                                content_type=self.content_type or 'text/plain',
                                source='raw'))
        return found

    def _xml_targets(self, headers):
        """Each text node becomes an injection point, in place."""
        found = []
        for match in re.finditer(r'<([A-Za-z_][\w.:-]*)([^>]*)>([^<>]{1,200})</\1>',
                                 self.body):
            name, value = match.group(1), match.group(3)
            if not value.strip():
                continue
            template = (self.body[:match.start(3)] + '[INJECT]' +
                        self.body[match.end(3):])
            found.append(Target(self.url, name, value, self.method, XML,
                                data={'__raw__': template},
                                headers=dict(headers),
                                cookies=dict(self.cookies),
                                content_type=self.content_type or 'application/xml',
                                source='raw'))
        return found

    def _marked_targets(self):
        """`*` in the file pins the points: test those and nothing else."""
        headers = self.base_headers()
        found = []
        if _MARKER in self.raw_path:
            parsed = urlparse(self.url)
            for index in _positions(parsed.path + ('?' + parsed.query
                                                   if parsed.query else ''),
                                    _MARKER):
                whole = parsed.path + ('?' + parsed.query if parsed.query else '')
                template = ('%s://%s%s' % (self.scheme, self.host,
                                           _replace_at(whole, index, '[INJECT]')))
                name = _marked_name(whole, index,
                                    'marked-url-%d' % (index,))
                found.append(Target(self.url, name, '',
                                    self.method, 'path', path_template=template,
                                    headers=dict(headers),
                                    cookies=dict(self.cookies),
                                    data=self._form_data(),
                                    json_body=self._json_body(),
                                    source='raw-marked'))
        for index in _positions(self.body, _MARKER):
            template = _replace_at(self.body, index, '[INJECT]')
            found.append(Target(self.url,
                                _marked_name(self.body, index,
                                             'marked-body-%d' % (index,)), '',
                                self.method, XML,
                                data={'__raw__': template},
                                headers=dict(headers),
                                cookies=dict(self.cookies),
                                content_type=self.content_type or 'text/plain',
                                source='raw-marked'))
        log.verbose('%d injection point(s) marked with * in the request file'
                 % len(found))
        return found


def _positions(text, char):
    return [index for index, value in enumerate(text or '') if value == char]


# A `name=value` pair ending at the marker, in a query string, a form body or
# a JSON document.
_PAIR_BEFORE = re.compile(
    r'(?:^|[?&;\s{,])"?([A-Za-z_][\w.\[\]-]{0,63})"?\s*[=:]\s*"?[^&;"\s]*$')


def _marked_name(text, index, fallback):
    """What to call a target marked with `*`, for the report.

    `marked-body-9` is accurate and useless: a triager reading "[body:
    marked-body-9]" cannot tell which parameter was injected.  When the
    marker sits at the end of a `name=value` pair - which is where an
    operator puts it - the pair's name is what the report should say.
    """
    match = _PAIR_BEFORE.search((text or '')[:index])
    if match:
        return match.group(1)
    return fallback


def _replace_at(text, index, replacement):
    return text[:index] + replacement + text[index + 1:]


def _parse_cookies(headers):
    raw = headers.get('Cookie') or headers.get('cookie') or ''
    jar = {}
    for pair in raw.split(';'):
        if '=' in pair:
            name, value = pair.split('=', 1)
            jar[name.strip()] = value.strip()
    return jar
