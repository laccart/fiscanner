"""Pulling parameter names out of whatever the server sends back.

paramFuzzer and DeepVex make the same point from two directions: most of an
application's parameters are never in a link.  They are in the JavaScript that
builds the request, in a hidden input, in a data attribute, in an object
literal that becomes a JSON body.  This module reads all of those.

Everything here is regex-and-parse work on text already fetched - it sends no
requests of its own.
"""
import json
import re
from html import unescape
from urllib.parse import urljoin, urlparse, parse_qsl

try:
    import warnings
    from bs4 import BeautifulSoup
    # A crawl hits sitemaps, RSS, and XML error documents from CDNs.  None of
    # them hold a <form>, so parsing them with the HTML parser is harmless -
    # but bs4 prints a multi-line warning about it and buries the scan output.
    try:
        from bs4 import XMLParsedAsHTMLWarning
        warnings.filterwarnings('ignore', category=XMLParsedAsHTMLWarning)
    except Exception:                                # pragma: no cover
        pass
    _HAVE_BS4 = True
except Exception:                                    # pragma: no cover
    _HAVE_BS4 = False

from .config import NOISE_PARAMS

# A parameter name: what frameworks actually accept.
_NAME = r'[A-Za-z_][A-Za-z0-9_.\-\[\]]{0,39}'

_HREF = re.compile(r'''(?:href|src|action|data-url|data-href|formaction)\s*=\s*["']([^"'>\s]+)''', re.I)
_URL_IN_TEXT = re.compile(r'''["'`](/[^"'`<>\s]{1,200}\?[^"'`<>\s]{1,300})["'`]''')
_ABS_URL = re.compile(r'''https?://[^\s"'`<>]{4,300}''')

_INPUT = re.compile(r'''<(?:input|textarea|select|button)\b[^>]*>''', re.I)
_ATTR = re.compile(r'''(\w[\w-]*)\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s">]+))''')

_FORM = re.compile(r'''<form\b(.*?)</form>''', re.I | re.S)
_FORM_OPEN = re.compile(r'''<form\b([^>]*)>''', re.I)

_SCRIPT = re.compile(r'''<script\b[^>]*>(.*?)</script>''', re.I | re.S)
_SCRIPT_SRC = re.compile(r'''<script\b[^>]*\bsrc\s*=\s*["']([^"']+)["']''', re.I)

# The same object-key idea, restricted to keys a build tool would not have
# invented.  Used in place of the first pattern below on minified scripts.
_QUOTED_KEY = re.compile(r'''["'](%s)["']\s*:\s*(?:["'`]|\d|true|false|null)''' % _NAME)

# JavaScript sources of parameter names
_JS_PATTERNS = [
    # {name: value} object keys and JSON keys
    re.compile(r'''["']?(%s)["']?\s*:\s*(?:["'`]|\d|true|false|null|\w)''' % _NAME),
    # searchParams.get('x'), params.get("x"), getParameter('x')
    re.compile(r'''(?:searchParams|params|query|args|formData|data)\s*\.\s*(?:get|has|append|set|delete)\s*\(\s*["'](%s)["']''' % _NAME),
    re.compile(r'''getParameter\s*\(\s*["'](%s)["']''' % _NAME),
    # form.append('x', ...)  /  fd.set("x", ...)
    re.compile(r'''\.\s*(?:append|set)\s*\(\s*["'](%s)["']\s*,''' % _NAME),
    # name="x" inside JS-built markup
    re.compile(r'''\bname\s*[=:]\s*["'](%s)["']''' % _NAME),
    # $_GET['x'] / $_POST["x"] / request.args.get('x') left in inline code
    re.compile(r'''\$_(?:GET|POST|REQUEST|COOKIE)\s*\[\s*["'](%s)["']''' % _NAME),
    re.compile(r'''request\.(?:args|form|values|GET|POST)(?:\.get)?\s*[\(\[]\s*["'](%s)["']''' % _NAME),
    # ?a=b&c=d inside a string
    re.compile(r'''[?&](%s)=''' % _NAME),
    # GraphQL variables
    re.compile(r'''\$(%s)\s*:''' % _NAME),
]

# Words that appear in every bundle and are never parameters.
_JS_STOPWORDS = {
    'function', 'return', 'var', 'let', 'const', 'this', 'true', 'false',
    'null', 'undefined', 'window', 'document', 'default', 'export', 'import',
    'class', 'extends', 'typeof', 'instanceof', 'prototype', 'constructor',
    'length', 'push', 'pop', 'slice', 'splice', 'concat', 'join', 'map',
    'filter', 'reduce', 'foreach', 'style', 'display', 'position', 'width',
    'height', 'color', 'margin', 'padding', 'border', 'font', 'background',
    'top', 'left', 'right', 'bottom', 'children', 'parent', 'props', 'state',
    'react', 'component', 'render', 'module', 'exports', 'require', 'define',
    'string', 'number', 'boolean', 'object', 'array', 'symbol', 'promise',
    'then', 'catch', 'finally', 'async', 'await', 'yield', 'static', 'super',
    'href', 'src', 'alt', 'rel', 'target', 'onclick', 'onload', 'onerror',
    'charset', 'viewport', 'content', 'http-equiv', 'crossorigin', 'integrity',
}

# Words that are both a JavaScript builtin and a published inclusion
# parameter.  `document` and `content` are in the top-25 list this tool ranks
# by, `module` and `style` and `render` are in its name families - and every
# one of them was in the stopword list above, so they could never be
# harvested from a bundle at all.  A word in both sets is worth the one
# mining request it costs to disprove.
_INCLUSION_WORDS = {
    'document', 'content', 'module', 'style', 'render', 'src', 'target',
    'class', 'require', 'import', 'export', 'component', 'display',
    'static', 'charset',
}
_JS_STOPWORDS -= _INCLUSION_WORDS


# Shapes a query-string name cannot have.  These come from a regex that
# matched across a piece of JavaScript rather than a name - `a.setUTCHours`,
# `C[b]`, `lastProps[propKey]`, `Float32Array]` were all in one real bundle -
# and every one of them costs a mining request to disprove.
_NOT_A_NAME = re.compile(r'[\[\]().,;:\s{}<>/\\"\'`+*=|&$#@!?%^~]')


def _clean_names(names):
    out = set()
    for name in names:
        name = (name or '').strip()
        if not name or len(name) < 2 or len(name) > 40:
            continue
        lower = name.lower()
        if lower in _JS_STOPWORDS or lower in NOISE_PARAMS:
            continue
        if name.isdigit():
            continue
        if not re.match(r'^[A-Za-z_]', name):
            continue
        if _NOT_A_NAME.search(name):
            continue
        out.add(name)
    return out


# Identifiers that are structurally not parameter names.  A minified bundle
# hands over thousands of these, and the cost is not cosmetic: every one of
# them is a name the miner has to send to the target before it can be ruled
# out.  On a React site this was 1,836 names and about a thousand requests to
# discover a single real parameter.
_FRAMEWORK_SHAPES = [
    re.compile(r'^on[A-Z]'),                 # onMouseUpCapture, onLoadStart
    re.compile(r'^_{1,2}[A-Za-z]'),          # __webpack, _debugOwner
    re.compile(r'^[A-Z0-9_]{4,}$'),          # REACT_FORWARD_REF_TYPE
    re.compile(r'^(?:use|unstable_|REACT|ng|v-|aria|data-)'),
    re.compile(r'(?:[A-Z][a-z]+){3,}'),      # useSyncExternalStore
    re.compile(r'^(?:get|set|has|is|to|on)[A-Z][a-z]+[A-Z]'),
    # JavaScript's own global constructors, which arrive through the same
    # object-key patterns as everything else.  A closed list, and none of
    # them is a parameter name: `Float32Array` was costing a mining request
    # on every bundle that touches binary data.
    re.compile(r'^(?:Int|Uint|Float|BigInt|BigUint)\d*(?:Clamped)?Array$'),
    re.compile(r'^(?:ArrayBuffer|SharedArrayBuffer|DataView|WeakMap|WeakSet|'
               r'WeakRef|Promise|Symbol|Proxy|Reflect|Intl|JSON|Math|RegExp|'
               r'TypeError|RangeError|SyntaxError|EvalError|URIError|'
               r'ReferenceError|AggregateError|FinalizationRegistry|'
               r'Generator|AsyncFunction|Atomics|Reflect)$'),
]

# Attribute and CSS-property names that arrive through the same patterns.
_MARKUP_WORDS = re.compile(
    r'^(?:stroke|fill|clip|mask|marker|font|text|glyph|baseline|overline|'
    r'underline|strikethrough|panose|unicode|vert|horiz|cap|x|y|cx|cy|rx|ry|'
    r'dx|dy|d|k[1-4]?|in[12]?|mode|result|operator|primitive|kernel|order|'
    r'divisor|bias|scale|surface|diffuse|specular|light|azimuth|elevation|'
    r'points|path|offset|spacing|adjust|weight|variant|stretch|decoration|'
    r'rendering|shape|image|color|alignment|dominant|writing|direction|'
    r'letter|word|white|word-spacing|cell|frame|rules|span|axis|char|valign|'
    r'nowrap|marginwidth|marginheight|scrolling|longdesc|hspace|vspace|'
    r'bgcolor|background|link|vlink|alink|compact|noshade|nohref|ismap|'
    r'usemap|coords|shape|archive|codebase|codetype|declare|standby|'
    r'classid|profile|scheme|accept|acceptcharset|enctype|formaction|'
    r'formenctype|formmethod|formnovalidate|formtarget|keytype|keygen|'
    r'mediagroup|muted|preload|poster|controls|autoplay|loop|seamless|'
    r'sandbox|srcdoc|srcset|imagesrcset|imagesizes|sizes|crossorigin|'
    r'referrerpolicy|allowfullscreen|allowtransparency|frameborder)'
    r'[a-z-]{0,24}$', re.I)


def plausible_param(name, known=()):
    """Could a developer have written `?<name>=` on purpose?

    A name already on a wordlist is kept whatever it looks like - `id`, `q`,
    `cmd`, `dir` and `ip` are all short and all real.  Everything else has to
    survive the shapes above and be long enough to have been chosen rather
    than generated.
    """
    if not name:
        return False
    lower = name.lower()
    if lower in known:
        # A wordlist hit normally settles it - but the wordlist contains
        # single letters (`c`, `q`, `id`), and a minified bundle is made of
        # single-letter and CamelCase identifiers.  Case-folding `C` onto the
        # wordlist's `c` let every one of them through.  A short name only
        # counts when it is spelled the way somebody writes a parameter.
        if len(name) <= 3 and name != lower:
            return False
        return True
    if len(name) <= 3:
        # Short names are where minified identifiers live.  Without a wordlist
        # hit there is nothing to tell `Fd` from `dir`.
        return False
    if '-' in name:
        # A dash in a name that is not on a wordlist means a header or a CSS/SVG
        # attribute (`Content-Type`, `accent-height`, `stroke-dashoffset`), not
        # a query parameter someone wrote.
        return False
    if _MARKUP_WORDS.match(name):
        return False
    for shape in _FRAMEWORK_SHAPES:
        if shape.search(name):
            return False
    if not re.search(r'[aeiou]', lower):
        return False
    return True


# ------------------------------------------------------------------- html ---
def links(body, base_url):
    """Every URL referenced by a document."""
    found = set()
    for match in _HREF.finditer(body or ''):
        raw = unescape(match.group(1)).strip()
        if not raw or raw.startswith(('#', 'javascript:', 'mailto:', 'tel:', 'data:')):
            continue
        found.add(urljoin(base_url, raw))
    for match in _URL_IN_TEXT.finditer(body or ''):
        found.add(urljoin(base_url, unescape(match.group(1))))
    for match in _ABS_URL.finditer(body or ''):
        found.add(unescape(match.group(0)).rstrip('\\",\')'))
    return found


def script_urls(body, base_url):
    return {urljoin(base_url, unescape(m.group(1)))
            for m in _SCRIPT_SRC.finditer(body or '')}


def inline_scripts(body):
    return [m.group(1) for m in _SCRIPT.finditer(body or '')]


def forms(body, base_url):
    """Form descriptors: action, method, enctype, inputs {name: value}."""
    if (body or '').lstrip()[:5].lower().startswith('<?xml'):
        return []                                    # XML holds no HTML forms
    if _HAVE_BS4:
        return _forms_bs4(body, base_url)
    return _forms_regex(body, base_url)


def _forms_bs4(body, base_url):
    out = []
    try:
        soup = BeautifulSoup(body or '', 'html.parser')
    except Exception:
        return _forms_regex(body, base_url)
    for form in soup.find_all('form'):
        inputs = {}
        for field in form.find_all(['input', 'textarea', 'select', 'button']):
            name = field.get('name')
            if not name:
                continue
            field_type = (field.get('type') or '').lower()
            if field_type in ('submit', 'button', 'image', 'reset', 'file'):
                continue
            value = field.get('value') or ''
            if field.name == 'select':
                option = field.find('option')
                value = (option.get('value') if option and option.get('value')
                         else (option.text.strip() if option else ''))
            inputs[name] = value or _seed_for(name, field_type)
        if not inputs:
            continue
        out.append({
            'action': urljoin(base_url, form.get('action') or base_url),
            'method': (form.get('method') or 'GET').upper(),
            'enctype': (form.get('enctype') or '').lower(),
            'inputs': inputs,
            'page': base_url,
        })
    return out


def _forms_regex(body, base_url):
    out = []
    for block in _FORM.finditer(body or ''):
        chunk = block.group(1)
        opening = _FORM_OPEN.search('<form' + chunk.split('>', 1)[0] + '>')
        attributes = dict(_attrs(opening.group(1))) if opening else {}
        inputs = {}
        for tag in _INPUT.finditer(chunk):
            attrs = dict(_attrs(tag.group(0)))
            name = attrs.get('name')
            if not name:
                continue
            if (attrs.get('type') or '').lower() in ('submit', 'button', 'image',
                                                     'reset', 'file'):
                continue
            inputs[name] = attrs.get('value') or _seed_for(name, attrs.get('type'))
        if not inputs:
            continue
        out.append({
            'action': urljoin(base_url, attributes.get('action') or base_url),
            'method': (attributes.get('method') or 'GET').upper(),
            'enctype': (attributes.get('enctype') or '').lower(),
            'inputs': inputs,
            'page': base_url,
        })
    return out


def _attrs(text):
    for match in _ATTR.finditer(text or ''):
        value = match.group(2) or match.group(3) or match.group(4) or ''
        yield match.group(1).lower(), unescape(value)


# Anchored at a word boundary, not an unqualified `endswith`.  `"page"` ends
# with `"age"`, so a bare suffix test seeded the single most productive
# inclusion parameter there is with `1` instead of `index` - and a router that
# expects a page name rejects `1` long before it reaches its include.
_NUMERIC_NAME = re.compile(r'(?:^|[_\-.])(?:id|ids|count|qty|quantity|age|'
                           r'num|number|amount|total|page_?num)$')
_PASSWORD_NAME = re.compile(r'(?:^|[_\-.])(?:pass|passwd|password|pwd|'
                            r'passphrase)(?:$|[_\-.])')


def _seed_for(name, field_type=None):
    """A plausible value for an empty field - a blank one is rarely queried.

    The declared input type decides first, because that is what the
    application's own validation looks at.  After that the name decides, and
    it defers to `targets.seed_value`: a form field called `page` wants
    `index`, one called `lang` wants `en`, one called `template` wants
    `default`.  Seeding those with a generic `test` is how a router rejects
    the value before the request ever reaches the include statement, and the
    parameter is then written off as inert.

    Two seed functions with different opinions was the bug here: this one
    said `test` for every name it did not recognise, while the mined-parameter
    path already knew better.
    """
    lowered = (name or '').lower()
    kind = (field_type or '').lower()
    if kind == 'email' or 'email' in lowered:
        return 'test@example.com'
    if kind == 'number' or _NUMERIC_NAME.search(lowered):
        return '1'
    if kind == 'date' or 'date' in lowered:
        return '2024-01-01'
    if kind in ('checkbox', 'radio'):
        return '1'
    if _PASSWORD_NAME.search(lowered):
        return 'Passw0rd!'
    if 'url' in lowered or 'link' in lowered:
        return 'https://example.com/'

    from .targets import seed_value
    guess = seed_value(name)
    # '1' is that function's own "no idea"; for a text field a word is the
    # better generic.
    return 'test' if guess == '1' else guess


def html_params(body):
    """Names visible in the markup: inputs, data attributes, meta names."""
    names = set()
    for tag in _INPUT.finditer(body or ''):
        attrs = dict(_attrs(tag.group(0)))
        if attrs.get('name'):
            names.add(attrs['name'])
        if attrs.get('id'):
            names.add(attrs['id'])
    for match in re.finditer(r'''data-(%s)\s*=''' % _NAME, body or '', re.I):
        names.add(match.group(1))
    return _clean_names(names)


# --------------------------------------------------------------------- js ---
def minified(text):
    """Is this a build artefact rather than something a person typed?

    Decided on line length, because that is the one property minification
    always changes and formatting style never does.
    """
    body = text or ''
    if len(body) < 4000:
        return False
    lines = body.split('\n', 400)[:400]
    longest = max((len(line) for line in lines), default=0)
    return longest > 600 or (len(body) / max(1, len(lines))) > 240


def js_params(text):
    """Parameter names a script mentions.

    The bare object-key pattern (`{name: value}`) is the one that finds
    parameters in a hand-written inline config - and the one that returns
    every property name in a minified bundle.  So it is only applied to
    scripts that were not minified; in a bundle, a key has to be quoted to
    count, which is what a JSON payload or a config object looks like.
    """
    names = set()
    body = text or ''
    if len(body) > 2_000_000:                 # a 2 MB bundle is enough evidence
        body = body[:2_000_000]
    patterns = _JS_PATTERNS
    if minified(body):
        patterns = [_QUOTED_KEY] + _JS_PATTERNS[1:]
    for pattern in patterns:
        for match in pattern.finditer(body):
            names.add(match.group(1))
    return _clean_names(names)


def js_endpoints(text, base_url):
    """Paths a bundle builds requests to."""
    found = set()
    body = text or ''
    for match in re.finditer(r'''["'`](/[A-Za-z0-9_\-./]{2,120})["'`]''', body):
        path = match.group(1)
        if path.startswith('//') or '.' in path.rsplit('/', 1)[-1][:1]:
            continue
        found.add(urljoin(base_url, path))
    for match in _URL_IN_TEXT.finditer(body):
        found.add(urljoin(base_url, match.group(1)))
    return found


def params_from_urls(urls):
    """Query-string names across a pile of URLs (ParameterX's whole job)."""
    names = set()
    for url in urls:
        try:
            query = urlparse(url).query
        except ValueError:
            continue
        for name, _ in parse_qsl(query, keep_blank_values=True):
            names.add(name)
    return _clean_names(names)


def json_body(text):
    """Parse a JSON document, or return None."""
    if not text:
        return None
    stripped = text.strip()
    if not stripped or stripped[0] not in '{[':
        return None
    try:
        return json.loads(stripped)
    except ValueError:
        return None
