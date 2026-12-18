"""Deciding what to test first.

Parth's observation is the seed: a parameter's *name* predicts its bug class,
and its table ships with this tool.  File inclusion then reverses the value
heuristic a command-injection scanner uses.  `?host=10.0.0.1` is a great
command-injection candidate and a poor inclusion one; `?page=home`,
`?template=default`, `?lang=en_US`, `?file=report` are the opposite - a short
unremarkable word that the application is about to turn into a filename by
gluing a directory in front and an extension behind.

The three facts, in order of weight:

  1. what the name says the value *is* - a page, a file, a template, a
     language, a view, a document, an include;
  2. what the value looks like - a bare word or a relative filename beats an
     integer, but an integer is not written off, because `include($page .
     '.php')` is exactly as common with numbered pages;
  3. where the endpoint lives - /download, /export, /view, /render, /theme.

The top-25 list published by @trbughunters is folded in whole: those names
are there because they are the ones that pay.

Ranking never removes a parameter unless the operator asks for a cap.  It
decides who goes first, because the budget usually runs out before the list
does.
"""
import json
import os
import re

from .targets import BODY, COOKIE, HEADER, JSON, PATH, QUERY

_DB = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                   'db', 'param-rules.json')

# The published top-25 LFI parameters.  Kept as its own group and weighted
# highest: it is the only group in this file that comes from measured payouts
# rather than from reasoning about names.
_TOP25 = {
    'cat', 'dir', 'action', 'board', 'date', 'detail', 'file', 'download',
    'path', 'folder', 'prefix', 'include', 'page', 'inc', 'locate', 'show',
    'doc', 'site', 'type', 'view', 'content', 'document', 'layout', 'mod',
    'conf',
}

# A name that says "this is a path or a file".
_FILE = {
    'filename', 'fname', 'filepath', 'file_path', 'filenames', 'files',
    'directory', 'dirname', 'pathname', 'subdir', 'basedir', 'rootdir',
    'src', 'source', 'target', 'dest', 'destination', 'output', 'input',
    'img', 'image', 'photo', 'picture', 'icon', 'avatar', 'logo', 'media',
    'attachment', 'attach', 'upload', 'uploads', 'archive', 'backup',
    'export', 'import', 'dump', 'report', 'invoice', 'receipt', 'pdf',
    'log', 'logfile', 'logname', 'log_identifier', 'cobrandingimagename',
    'resource', 'asset', 'static', 'name', 'item', 'url', 'uri', 'link',
    'read', 'load', 'open', 'fetch', 'get', 'retrieve', 'stream',
}

# A name that says "this picks a file the server will interpret".
_INCLUDE = {
    'template', 'tpl', 'tmpl', 'theme', 'skin', 'style', 'layout', 'view',
    'partial', 'component', 'widget', 'block', 'module', 'plugin', 'addon',
    'extension', 'ext', 'class', 'controller', 'require', 'requires',
    'includes', 'import_file', 'load_file', 'pagename', 'screen', 'panel',
    'section', 'tab', 'menu', 'nav', 'route', 'handler', 'script',
}

# The localisation family, which is the single most productive inclusion
# parameter in the wild: a language name is a filename by design.
_LOCALE = {
    'lang', 'language', 'locale', 'l10n', 'i18n', 'translation', 'translate',
    'country', 'region', 'culture', 'charset', 'encoding', 'currency',
}

# Names that say the value is about to be *read from disk and rendered*.
_RENDER = {
    'render', 'preview', 'thumbnail', 'thumb', 'convert', 'transform',
    'print', 'display', 'output_file', 'html', 'md', 'markdown', 'xml',
    'json_file', 'csv', 'xls', 'config', 'configuration', 'settings',
    'setting', 'ini', 'yaml', 'yml', 'env', 'properties', 'manifest',
    'schema', 'definition', 'spec', 'descriptor', 'profile',
}

_GROUPS = (
    ('published top-25 inclusion parameter', _TOP25, 34),
    ('file or path', _FILE, 28),
    ('a file the server interprets', _INCLUDE, 30),
    ('localisation, where the value is a filename by design', _LOCALE, 30),
    ('configuration or rendering input', _RENDER, 22),
)

# Endpoint paths that exist because something opens a file.
_PATH_HINTS = [
    (re.compile(r'/(?:download|dl|getfile|get_file|readfile|fetchfile|'
                r'attachment|export|report|invoice|receipt)\b', re.I), 30,
     'the endpoint path is a file delivery action'),
    (re.compile(r'/(?:view|viewer|preview|render|display|show|read|open)\b',
                re.I), 26,
     'the endpoint path names reading or rendering something'),
    (re.compile(r'/(?:include|inc|tpl|template|theme|skin|layout|partial|'
                r'widget)\b', re.I), 28,
     'the endpoint path names an include or a template'),
    (re.compile(r'/(?:admin|backup|restore|log|logs|logfile|debug|system|'
                r'config|settings?)\b', re.I), 20,
     'the endpoint path is an administrative or log action'),
    (re.compile(r'/(?:upload|uploads|files?|docs?|documents?|media|assets?|'
                r'images?|img)\b', re.I), 18,
     'the endpoint path is a file store'),
    (re.compile(r'/cgi-bin/', re.I), 22,
     'a CGI endpoint: the request maps to a process and a file, not a route'),
    (re.compile(r'\.(?:php|phtml|php[3457]|inc)(?:$|\?)', re.I), 24,
     'a PHP entry point, where include() and the wrapper family both live'),
    (re.compile(r'\.(?:jsp|jspx|do|action)(?:$|\?)', re.I), 14,
     'a Java entry point: traversal reads files and lists directories'),
    (re.compile(r'\.(?:aspx?|ashx|asmx)(?:$|\?)', re.I), 14,
     'a .NET entry point'),
]

# Value shapes.  The ordering is the opposite of a command-injection
# scanner's: a bare word is the best candidate here, because a bare word is
# what a filename looks like before the extension is glued on.
_SHAPE_SCORE = {
    'filename': 36,
    'path': 34,
    'text': 24,          # `home`, `default`, `en_US` - the classic case
    'enum': 20,
    'url': 20,
    'empty': 18,         # unknown is worth more than known-numeric
    'slug-id': 12,
    'numeric': 10,       # include($page . '.php') is common with numbers too
    'hostname': 8,
    'ip': 4,
    'command-like': 8,
    'email': 4,
    'date': 8,           # /logs/2024-01-01.log is a real pattern
    'decimal': 4,
    'uuid': 3,
    'hex': 3,
    'blob': 6,
}

_PLACE_SCORE = {QUERY: 12, BODY: 11, JSON: 10, PATH: 9, COOKIE: 5, HEADER: 4}

# A value that already looks like a file the server reads is the strongest
# single signal in this file: the parameter is not a candidate, it is the
# feature.
_EXTENSION_HINT = re.compile(
    r'\.(?:php|phtml|inc|tpl|twig|html?|htm|xml|json|ya?ml|ini|conf|cfg|'
    r'properties|txt|log|md|csv|pdf|jsp|aspx?|do)$', re.I)
_RELATIVE_HINT = re.compile(r'(?:^|[\\/])\.\.?[\\/]|^[a-z0-9_.-]+[\\/]', re.I)


def _load_rules():
    try:
        with open(_DB, encoding='utf-8') as handle:
            return json.load(handle)
    except Exception:
        return {}


_RULES = _load_rules()


def parth_classes(name):
    """The bug classes Parth associates with a parameter name."""
    return _RULES.get(name) or _RULES.get((name or '').lower()) or []


def _bare(name):
    """The last meaningful word of a parameter name.

    `user.profile.avatar_path` is ranked on `path`, not on the whole string,
    which is what makes JSON keys and nested form names rank at all.
    """
    text = (name or '').lower()
    if text.startswith('path:'):
        text = text[5:]
    text = text.rsplit('.', 1)[-1].rsplit('[', 1)[0].strip('_-')
    return text


def _words(name):
    """`backup_file_name` -> {backup, file, name, backup_file_name}."""
    text = _bare(name)
    pieces = {text}
    pieces |= set(re.split(r'[_\-]+', text))
    pieces |= {piece.lower() for piece in re.findall(r'[A-Z]?[a-z]+', name or '')}
    return {piece for piece in pieces if piece}


def name_interest(name):
    """How much this *name alone* suggests a file path.

    Used to order and cap the names harvested from scripts and archives
    before they are mined.  A crawl hands over thousands of candidates and
    every one costs a request to disprove, so the budget goes to the names
    that say `page`, `file`, `template` or `lang` first.
    """
    words = _words(name)
    points = 0
    for _label, group, weight in _GROUPS:
        if words & group:
            points += weight
    classes = parth_classes(name) or parth_classes(_bare(name))
    if 'lfi' in classes:
        points += 30
    elif classes:
        points += 6
    return points


def score(target):
    """Assign target.score and target.reasons.  Returns the score."""
    words = _words(target.param)
    points, reasons = 0, []

    classes = parth_classes(target.param) or parth_classes(_bare(target.param))
    if 'lfi' in classes:
        points += 32
        reasons.append('Parth: name is LFI-associated')
    elif classes:
        points += 5
        reasons.append('Parth: name is injection-associated (%s)'
                       % ','.join(classes))

    matched = []
    for label, group, weight in _GROUPS:
        hit = words & group
        if hit:
            points += weight
            matched.append(label)
            reasons.append('name suggests %s (%s)'
                           % (label, ', '.join(sorted(hit))))
    if len(matched) > 1:
        # `template_file`, `log_path`, `lang_include` - a name in two groups
        # is a better bet than either group alone.
        points += 10

    points += _SHAPE_SCORE.get(target.shape, 10)
    reasons.append('value shape: %s' % target.shape)

    value = str(target.value or '')
    if _EXTENSION_HINT.search(value):
        points += 20
        reasons.append('the value already carries a file extension the server '
                       'reads - this parameter *is* a filename')
    elif _RELATIVE_HINT.search(value):
        points += 16
        reasons.append('the value already carries a path separator')

    points += _PLACE_SCORE.get(target.place, 4)

    path = (target.base_url or '').lower()
    for pattern, weight, why in _PATH_HINTS:
        if pattern.search(path):
            points += weight
            reasons.append(why)
            break

    if target.source == 'mined':
        points += 10
        reasons.append('hidden parameter: not linked anywhere, only found by '
                       'mining')
    elif target.source in ('wayback', 'otx', 'commoncrawl'):
        points += 5
        reasons.append('archived parameter, no longer linked')
    elif target.source == 'arjun':
        points += 10
        reasons.append('hidden parameter, found by Arjun')

    if target.place == PATH:
        reasons.append('path segment: no parameter list would find this')

    target.score = points
    target.reasons = reasons
    return points


def rank(targets, cap=0):
    for target in targets:
        score(target)
    ordered = sorted(targets, key=lambda t: (-t.score, t.param))
    return ordered[:cap] if cap else ordered
