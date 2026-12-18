"""Injection points.

A "parameter" in this tool is anything the application reads and might glue
into a filesystem path: query string, form field, JSON key at any depth, XML
text node, path segment, request header, cookie.  Every one of them becomes a
Target, and a Target knows how to build the request that carries one value.

Keeping the request-building here is what lets the engines stay honest: they
ask for "the same request with this value" and cannot accidentally change two
things at once.
"""
import copy
import json
import re
from urllib.parse import parse_qsl, urlencode, urlparse, urlunparse

from .config import ASSET_EXT, INJECTABLE_HEADERS, NOISE_PARAMS

QUERY, BODY, JSON, PATH, HEADER, COOKIE, XML = (
    'query', 'body', 'json', 'path', 'header', 'cookie', 'xml')

_UUID = re.compile(r'^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$', re.I)
_DATE = re.compile(r'^\d{4}[-/]\d{1,2}[-/]\d{1,2}([T ]\d{2}:\d{2}(:\d{2})?)?$')
_NUMERIC = re.compile(r'^-?\d{1,12}$')
_DECIMAL = re.compile(r'^-?\d+\.\d+$')
_EMAIL = re.compile(r'^[^@\s]+@[^@\s]+\.[a-z]{2,}$', re.I)
_SLUG_ID = re.compile(r'^[\w-]*?(\d{2,})$')
_HEX = re.compile(r'^[0-9a-f]{8,64}$', re.I)

# Shapes that decide the test order.  `rank.py` scores them, and it scores
# them the opposite way round from a command-injection scanner: a hostname or
# an IP is a poor inclusion candidate, while a bare word and a relative
# filename are the two best - they are what a filename looks like before the
# directory and the extension are glued on.
_IP = re.compile(r'^\d{1,3}(?:\.\d{1,3}){3}(?::\d{1,5})?$')
_HOSTNAME = re.compile(r'^(?!-)[a-z0-9-]{1,63}(?:\.(?!-)[a-z0-9-]{1,63})+\.?$', re.I)
_URL = re.compile(r'^[a-z][a-z0-9+.-]*://', re.I)
# A lone "/" is a redirect target, not a filesystem path: something has to
# follow the separator before the value is worth ranking as one.
_PATH = re.compile(r'^(?:[a-z]:[\\/]|[\\/]|\.{1,2}[\\/])[^\s]{1,200}$', re.I)
_FILENAME = re.compile(r'^[\w][\w .()-]{0,80}\.[A-Za-z0-9]{1,8}$')
# A value that already carries flags - `-f report.pdf`, `--input x` - means
# the endpoint hands values to a program verbatim.  Low value here, but worth
# recognising so it is not mistaken for a filename.
_COMMAND_LIKE = re.compile(r'^-{1,2}[a-z][\w-]*|(?:^|\s)-{1,2}[a-z][\w-]*\s', re.I)

# Last labels that make a dotted string a file rather than a host.
_FILE_TAILS = {
    'txt', 'log', 'csv', 'json', 'xml', 'yml', 'yaml', 'ini', 'conf', 'cfg',
    'pdf', 'doc', 'docx', 'xls', 'xlsx', 'ppt', 'pptx', 'rtf', 'md',
    'png', 'jpg', 'jpeg', 'gif', 'bmp', 'svg', 'webp', 'tiff', 'ico',
    'mp3', 'mp4', 'avi', 'mov', 'wav', 'mkv', 'webm', 'flac',
    'zip', 'gz', 'tar', 'tgz', 'bz2', 'xz', 'rar', '7z', 'bak', 'dump',
    'sql', 'db', 'sqlite', 'php', 'asp', 'aspx', 'jsp', 'html', 'htm',
    'js', 'css', 'py', 'rb', 'pl', 'sh', 'bat', 'exe', 'dll', 'bin', 'iso',
    'key', 'pem', 'crt', 'cer', 'p12', 'pfx',
}


def value_shape(value):
    """What kind of value the parameter normally carries."""
    text = '' if value is None else str(value).strip()
    if text == '':
        return 'empty'
    if _URL.match(text):
        return 'url'
    if _IP.match(text):
        return 'ip'
    if _PATH.match(text):
        return 'path'
    if _COMMAND_LIKE.match(text):
        return 'command-like'
    if _NUMERIC.match(text):
        return 'numeric'
    if _DECIMAL.match(text):
        return 'decimal'
    if _UUID.match(text):
        return 'uuid'
    if _DATE.match(text):
        return 'date'
    if _EMAIL.match(text):
        return 'email'
    if text.lower() in ('true', 'false', 'yes', 'no', 'asc', 'desc'):
        return 'enum'
    # `report.pdf` and `router.lan` have the same shape; the last label
    # decides which one it is, and an unknown label is read as a hostname
    # because that is the reading with the higher payoff if it is right.
    if _HOSTNAME.match(text):
        tail = text.rstrip('.').rsplit('.', 1)[-1].lower()
        return 'filename' if tail in _FILE_TAILS else 'hostname'
    if _FILENAME.match(text):
        return 'filename'
    if _HEX.match(text):
        return 'hex'
    if _SLUG_ID.match(text):
        return 'slug-id'
    if len(text) > 64:
        return 'blob'
    return 'text'


class Target:
    """One parameter of one request."""

    def __init__(self, url, param, value='', method='GET', place=QUERY,
                 params=None, data=None, json_body=None, headers=None,
                 cookies=None, path_template=None, json_path=None,
                 content_type=None, source='crawl'):
        self.url = url
        self.param = param
        self.value = '' if value is None else str(value)
        self.method = method.upper()
        self.place = place
        self.params = dict(params or {})
        self.data = dict(data or {})
        self.json_body = json_body
        self.headers = dict(headers or {})
        self.cookies = dict(cookies or {})
        self.path_template = path_template     # '/a/{}/b' for PATH targets
        self.json_path = json_path             # ('user', 'id') for JSON
        self.content_type = content_type
        self.source = source

        self.shape = value_shape(self.value)
        self.score = 0
        self.reasons = []
        self.context_hint = None               # order-by | numeric | string

    # ---------------------------------------------------------- properties --
    @property
    def numeric(self):
        return self.shape in ('numeric', 'decimal')

    @property
    def base_url(self):
        parsed = urlparse(self.url)
        return urlunparse((parsed.scheme, parsed.netloc, parsed.path, '', '', ''))

    def key(self):
        return (self.method, self.base_url, self.place, self.param)

    def label(self):
        return '%s %s [%s:%s]' % (self.method, self.base_url, self.place, self.param)

    # ------------------------------------------------------------- request --
    def request_args(self, value):
        """Everything Requester.send() needs to carry `value` in this slot."""
        args = {
            'url': self.url,
            'method': self.method,
            'params': None,
            'data': None,
            'json_body': None,
            'headers': dict(self.headers),
            'cookies': dict(self.cookies) or None,
            # Where this method writes the query string itself, the transport
            # must not rewrite it: `requests` would decode `%2e` back to a dot
            # and `%73` back to an `s`, which is one whole traversal spelling
            # and every filename spelling gone before the socket.  See
            # `http.Requester._raw_send`.
            'exact': False,
        }

        if self.place == QUERY:
            # The query string is built here rather than handed to `requests`
            # as a dict, because urlencode would re-encode the payload's own
            # percent signs and a double-encoded traversal would arrive one
            # decode short of working.  See `http.encode_payload`.
            from .http import query_string
            params = dict(self.params)
            params[self.param] = value
            args['url'] = '%s?%s' % (self.base_url,
                                     query_string(params, self.param))
            args['params'] = None
            args['exact'] = True
        elif self.place == BODY:
            from .http import query_string
            data = dict(self.data)
            data[self.param] = value
            # A pre-built body string for the same reason: a dict would be
            # urlencoded and the payload changed on the way out.
            args['data'] = query_string(data, self.param)
            args['headers'].setdefault('Content-Type',
                                       'application/x-www-form-urlencoded')
            if self.params:
                args['url'] = '%s?%s' % (self.base_url,
                                         query_string(dict(self.params)))
        elif self.place == JSON:
            body = copy.deepcopy(self.json_body)
            _json_set(body, self.json_path, value)
            args['json_body'] = body
            args['params'] = dict(self.params) or None
        elif self.place == XML:
            args['data'] = self.data.get('__raw__', '').replace('[INJECT]', value)
            args['headers']['Content-Type'] = self.content_type or 'application/xml'
            args['params'] = dict(self.params) or None
        elif self.place == PATH:
            from .http import encode_path_payload, query_string
            args['url'] = self.path_template.replace(
                '[INJECT]', encode_path_payload(value))
            args['params'] = None
            args['exact'] = True
            if self.params:
                args['url'] = '%s?%s' % (args['url'],
                                         query_string(dict(self.params)))
        elif self.place == HEADER:
            args['headers'][self.param] = value
            args['params'] = dict(self.params) or None
            args['data'] = dict(self.data) or None
            args['json_body'] = self.json_body
        elif self.place == COOKIE:
            cookies = dict(self.cookies)
            cookies[self.param] = value
            args['cookies'] = cookies
            args['params'] = dict(self.params) or None
            args['data'] = dict(self.data) or None
            args['json_body'] = self.json_body

        if self.method == 'GET' and args['data'] is None and self.data:
            args['params'] = {**(args['params'] or {}), **self.data}
        return args

    def poc_url(self, value):
        """A copy-pasteable reproduction, for the report."""
        args = self.request_args(value)
        url = args['url']
        if args['params']:
            url = '%s?%s' % (url.split('?')[0], urlencode(args['params']))
        return url

    def curl(self, value):
        args = self.request_args(value)
        parts = ["curl -sk -i"]
        if self.method != 'GET':
            parts.append("-X %s" % self.method)
        for name, header_value in args['headers'].items():
            if name.lower() in ('accept', 'accept-language', 'connection'):
                continue
            parts.append("-H %s" % _shell_quote('%s: %s' % (name, header_value)))
        if args['cookies']:
            jar = '; '.join('%s=%s' % (k, v) for k, v in args['cookies'].items())
            parts.append("-b %s" % _shell_quote(jar))
        if args['json_body'] is not None:
            parts.append("-H 'Content-Type: application/json'")
            parts.append("--data %s" % _shell_quote(json.dumps(args['json_body'])))
        elif args['data']:
            body = args['data'] if isinstance(args['data'], str) else urlencode(args['data'])
            parts.append("--data %s" % _shell_quote(body))
        url = args['url']
        if args['params']:
            url = '%s?%s' % (url.split('?')[0], urlencode(args['params']))
        parts.append(_shell_quote(url))
        return ' '.join(parts)

    def __repr__(self):
        return '<Target %s>' % self.label()


def _shell_quote(text):
    return "'" + str(text).replace("'", "'\\''") + "'"


def _json_set(body, path, value):
    node = body
    for step in path[:-1]:
        node = node[step]
    node[path[-1]] = value


def _json_walk(node, prefix=()):
    """Yield (path_tuple, value) for every scalar leaf in a JSON document."""
    if isinstance(node, dict):
        for key, child in node.items():
            for item in _json_walk(child, prefix + (key,)):
                yield item
    elif isinstance(node, list):
        for index, child in enumerate(node):
            for item in _json_walk(child, prefix + (index,)):
                yield item
    else:
        yield prefix, node


# --------------------------------------------------------------- factories --
def targets_from_url(url, source='crawl'):
    parsed = urlparse(url)
    pairs = parse_qsl(parsed.query, keep_blank_values=True)
    if not pairs:
        return []
    params = dict(pairs)
    out = []
    for name, value in pairs:
        if name.lower() in NOISE_PARAMS:
            continue
        out.append(Target(url, name, value, 'GET', QUERY, params=params,
                          source=source))
    return out


def targets_from_form(form, source='form'):
    """`form` is the dict the crawler produces."""
    action = form.get('action') or ''
    method = (form.get('method') or 'GET').upper()
    inputs = form.get('inputs') or {}
    enctype = (form.get('enctype') or '').lower()
    if 'multipart' in enctype:
        return []                       # file uploads are a different tool
    out = []
    for name, value in inputs.items():
        if not name or name.lower() in NOISE_PARAMS:
            continue
        if method == 'GET':
            out.append(Target(action, name, value, 'GET', QUERY,
                              params=dict(inputs), source=source))
        else:
            out.append(Target(action, name, value, method, BODY,
                              data=dict(inputs), source=source))
    return out


def targets_from_json(url, body, method='POST', headers=None, source='json'):
    out = []
    for path, value in _json_walk(body):
        if not path or isinstance(value, (dict, list)):
            continue
        name = '.'.join(str(step) for step in path)
        if str(path[-1]).lower() in NOISE_PARAMS:
            continue
        out.append(Target(url, name, value, method, JSON, json_body=body,
                          json_path=path, headers=headers,
                          content_type='application/json', source=source))
    return out


_PATH_SKIP = {'api', 'v1', 'v2', 'v3', 'www', 'index', 'home', 'static',
              'assets', 'public', 'en', 'de', 'fr', 'tr', 'es'}

# Directories that hold files the web server streams from disk without ever
# passing the name to application code.  Their segments score well on shape -
# `app.bundle.js` is a filename, and a filename is this tool's best signal -
# and testing them is pure waste: on a real site the top five ranked path
# targets came back as four JavaScript assets.
_ASSET_DIRS = {'js', 'javascript', 'scripts', 'css', 'styles', 'stylesheets',
               'fonts', 'font', 'image', 'images', 'img', 'media', 'video',
               'audio', 'icons', 'ico', 'dist', 'build', 'vendor',
               'node_modules', 'bower_components', 'webjars', 'wp-includes',
               '_next', '_nuxt', 'chunks'}

# Extensions that mean "the browser asked for this, not a user".  Shared
# with the archive filter, and deliberately narrow: `.pdf`, `.zip`,
# `.csv`, `.log` and `.xml` are *not* assets, because
# `/download/report.pdf` is the highest-value shape in this whole tool -
# a download endpoint that takes a filename - and skipping it to save a
# request on a stylesheet would be a bad trade.
_STATIC_TAILS = ASSET_EXT


def targets_from_path(url, source='path'):
    """Path segments that look like they end up in a filename.

    /view/home, /download/report.pdf, /theme/default/header, /lang/en_US -
    the value is in the path, no parameter list will ever find it, and a
    router that resolves the segment to a file on disk is the same sink as
    `?page=` with none of the visibility.
    """
    parsed = urlparse(url)
    segments = [s for s in parsed.path.split('/') if s]
    if not segments:
        return []
    lowered = {piece.lower() for piece in segments}
    if lowered & _ASSET_DIRS:
        # Any segment of an asset path is a file the web server streams from
        # disk; the name never reaches application code.
        return []
    tail = segments[-1].lower().rsplit('.', 1)
    if len(tail) == 2 and tail[1] in _STATIC_TAILS:
        return []
    out = []
    for index, segment in enumerate(segments):
        if segment.lower() in _PATH_SKIP:
            continue
        shape = value_shape(segment)
        # Wider than a SQL scanner's filter, and deliberately so: a bare word
        # in a path - /view/home, /theme/default - is the most common
        # inclusion sink there is, and a dotted segment is not skipped either
        # because /download/report.pdf is the second most common.
        if shape not in ('numeric', 'uuid', 'slug-id', 'hex', 'filename',
                         'text', 'enum', 'date', 'hostname'):
            continue
        if len(segment) > 80:
            continue
        pieces = list(segments)
        pieces[index] = '[INJECT]'
        template = urlunparse((parsed.scheme, parsed.netloc,
                               '/' + '/'.join(pieces), '', '', ''))
        name = segments[index - 1] if index else 'segment%d' % index
        target = Target(url, 'path:%s' % name, segment, 'GET', PATH,
                        params=dict(parse_qsl(parsed.query, keep_blank_values=True)),
                        path_template=template, source=source)
        out.append(target)
    return out


def targets_from_headers(url, headers=None, source='header'):
    out = []
    for name in INJECTABLE_HEADERS:
        seed = {'X-Forwarded-For': '127.0.0.1', 'X-Real-IP': '127.0.0.1',
                'Referer': url}.get(name, '1')
        out.append(Target(url, name, seed, 'GET', HEADER,
                          headers=dict(headers or {}), source=source))
    return out


def targets_from_cookies(url, cookies, source='cookie'):
    out = []
    for name, value in (cookies or {}).items():
        if name.lower() in NOISE_PARAMS:
            continue
        out.append(Target(url, name, value, 'GET', COOKIE,
                          cookies=dict(cookies), source=source))
    return out


_SEED_PAGE = re.compile(r'(page|view|screen|panel|section|tab|menu|nav|'
                        r'content|detail|show|mod|board)', re.I)
_SEED_TEMPLATE = re.compile(r'(template|tpl|tmpl|theme|skin|style|layout|'
                            r'partial|component|widget|block|module|skin)', re.I)
_SEED_LOCALE = re.compile(r'(lang|language|locale|i18n|l10n|culture|'
                          r'translation)', re.I)
_SEED_DOC = re.compile(r'(doc|document|report|invoice|receipt|pdf|export|'
                       r'download|attachment)', re.I)
_SEED_IMAGE = re.compile(r'(img|image|photo|picture|icon|avatar|logo|'
                         r'thumb|media)', re.I)
_SEED_FILE = re.compile(r'(file|path|dir|folder|src|source|name|log|backup|'
                        r'archive|input|output|resource|asset|conf|config|'
                        r'include|inc|load|read|open)', re.I)
_SEED_URL = re.compile(r'(url|uri|link|callback|webhook|fetch|remote)', re.I)


def seed_value(name):
    """A first value that stands a chance of reaching the code path.

    A mined parameter has no value yet, and `1` is the wrong guess for most
    of them.  An inclusion sink normally validates the *shape* of the value
    before it builds the path - a router that expects a page name will reject
    `1` and never reach the include, and the parameter is then written off as
    inert.  The seed is picked from the name so that the very first request
    already looks like the value the handler was written for, which is also
    what makes the sink's error message - and therefore its concatenation -
    reachable.
    """
    text = name or ''
    if _SEED_LOCALE.search(text):
        return 'en'
    if _SEED_TEMPLATE.search(text):
        return 'default'
    if _SEED_PAGE.search(text):
        return 'index'
    if _SEED_IMAGE.search(text):
        return 'logo.png'
    if _SEED_DOC.search(text):
        return 'report.pdf'
    if _SEED_URL.search(text):
        return 'http://127.0.0.1/'
    if _SEED_FILE.search(text):
        return 'index'
    return '1'


def targets_from_params(url, names, method='GET', source='mined'):
    """Discovered parameter names with no known value yet."""
    parsed = urlparse(url)
    base = dict(parse_qsl(parsed.query, keep_blank_values=True))
    out = []
    for name in names:
        if name.lower() in NOISE_PARAMS or name in base:
            continue
        seed = seed_value(name)
        params = dict(base)
        params[name] = seed
        if method == 'GET':
            out.append(Target(url, name, seed, 'GET', QUERY, params=params,
                              source=source))
        else:
            out.append(Target(url, name, seed, method, BODY,
                              data={name: seed}, source=source))
    return out


# ------------------------------------------------------------------ dedupe --
_ID_IN_PATH = re.compile(r'/(?:\d+|[0-9a-f]{8}-[0-9a-f-]{20,})(?=/|$)', re.I)


def shape_of_url(url):
    """Collapse /product/1, /product/2, /product/3 into one handler."""
    parsed = urlparse(url)
    return '%s://%s%s' % (parsed.scheme, parsed.netloc,
                          _ID_IN_PATH.sub('/{id}', parsed.path))


def dedupe(targets, per_handler=3):
    """One target per (handler, parameter), and a cap per handler.

    Scanning ?id= on a thousand product pages proves the same bug a thousand
    times and costs the whole budget doing it.
    """
    seen = set()
    per_shape = {}
    out = []
    for target in targets:
        signature = (target.method, shape_of_url(target.base_url),
                     target.place, target.param)
        if signature in seen:
            continue
        shape_key = (target.method, shape_of_url(target.base_url))
        if per_handler and per_shape.get(shape_key, 0) >= per_handler and \
                target.place in (PATH, HEADER, COOKIE):
            continue
        seen.add(signature)
        per_shape[shape_key] = per_shape.get(shape_key, 0) + 1
        out.append(target)
    return out
