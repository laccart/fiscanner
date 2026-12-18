"""Archive sources: URLs the target used to serve and may still route.

ParameterX makes the case that this is worth doing on its own - a parameter
that was linked in 2019 and is no longer referenced anywhere is exactly the
parameter nobody has re-reviewed since.  Parth and Arjun pull from the same
three sources, so the three are here together.

These requests go to the archives, never to the target, but the URLs they
return are still filtered through the scope guard before anything is fetched.
"""
import json
import re
import shutil
import subprocess
from urllib.parse import urlparse

import requests

from . import log
from .config import ASSET_EXT
from .http import normalise

_TIMEOUT = 25


def _get(url, params=None, timeout=_TIMEOUT):
    try:
        response = requests.get(url, params=params, timeout=timeout,
                                headers={'User-Agent': 'fiscanner/1.0'})
        if response.status_code != 200:
            return None
        return response
    except requests.RequestException as exc:
        log.debug('archive source failed: %s (%s)' % (url, exc))
        return None


def wayback(domain, include_subdomains=True):
    host = ('*.%s' % domain) if include_subdomains else domain
    response = _get('https://web.archive.org/cdx/search/cdx', {
        'url': '%s/*' % host,
        'output': 'text',
        'fl': 'original',
        'collapse': 'urlkey',
        'filter': 'statuscode:200',
        'limit': 15000,
    })
    if not response:
        return set()
    return {line.strip() for line in response.text.splitlines() if line.strip()}


def otx(domain):
    urls = set()
    for page in range(1, 4):
        response = _get('https://otx.alienvault.com/api/v1/indicators/domain/'
                        '%s/url_list' % domain, {'limit': 500, 'page': page})
        if not response:
            break
        try:
            payload = response.json()
        except ValueError:
            break
        rows = payload.get('url_list') or []
        for row in rows:
            if row.get('url'):
                urls.add(row['url'])
        if not payload.get('has_next'):
            break
    return urls


def commoncrawl(domain, index='CC-MAIN-2024-33'):
    response = _get('https://index.commoncrawl.org/%s-index' % index,
                    {'url': '*.%s/*' % domain, 'output': 'json', 'limit': 5000})
    if not response:
        return set()
    urls = set()
    for line in response.text.splitlines():
        try:
            row = json.loads(line)
        except ValueError:
            continue
        if row.get('url'):
            urls.add(row['url'])
    return urls


def external(domain):
    """gau / waybackurls / katana, when the operator already has them.

    paramFuzzer shells out to katana for the same reason: a crawler that runs
    a headless browser sees requests this tool never will.
    """
    urls = set()
    for name, argv in (
            ('gau', ['gau', '--subs', '--threads', '5', domain]),
            ('waybackurls', ['waybackurls', domain]),
            ('katana', ['katana', '-u', 'https://%s' % domain, '-jc', '-d', '2',
                        '-silent', '-timeout', '10'])):
        binary = shutil.which(name)
        if not binary:
            continue
        try:
            log.verbose('running %s' % name)
            process = subprocess.run(argv, capture_output=True, text=True,
                                     timeout=180)
            for line in process.stdout.splitlines():
                line = line.strip()
                if line.startswith('http'):
                    urls.add(line)
        except (subprocess.SubprocessError, OSError) as exc:
            log.debug('%s failed: %s' % (name, exc))
    return urls


# Path shapes that are a file handler even with no query string.  An archive
# is full of these and they are the highest-value shape this tool looks for -
# `/download/report.pdf` is a download endpoint that takes a filename - so
# discarding every URL without a `?`, which is the right rule for a
# parameter-only scanner, throws away the best of what the archives hold.
_HANDLER_PATH = re.compile(
    r'/(?:download|dl|getfile|get_file|readfile|fetchfile|attachment|export|'
    r'report|invoice|receipt|view|viewer|preview|render|display|show|read|'
    r'open|include|inc|tpl|template|theme|skin|layout|partial|widget|doc|'
    r'docs|document|documents|file|files|media|backup|log|logs)\b', re.I)
# Extensions worth reaching through a path, as opposed to assets the browser
# asked for.  `config.ASSET_EXT` is the other side of this line.
_HANDLER_TAIL = re.compile(
    r'\.(?:php|phtml|inc|asp|aspx|ashx|jsp|jspx|do|action|cgi|pl|py|rb|'
    r'txt|log|csv|xml|json|ya?ml|ini|conf|cfg|properties|md|sql|bak)$', re.I)


def _useful(url):
    parsed = urlparse(url)
    tail = parsed.path.rsplit('/', 1)[-1]
    static = '.' in tail and tail.rsplit('.', 1)[-1].lower() in ASSET_EXT
    if static:
        return False
    if parsed.query:
        return True
    # No query string: keep it only if the path itself is a file handler.
    return bool(_HANDLER_TAIL.search(tail) or _HANDLER_PATH.search(parsed.path))


def collect(domain, scope, use_external=False, limit=4000):
    """Archived URLs worth testing, plus every parameter name seen."""
    from .extract import params_from_urls

    urls = set()
    for name, source in (('wayback', wayback), ('otx', otx),
                         ('commoncrawl', commoncrawl)):
        try:
            found = source(domain)
        except Exception as exc:                      # a source being down is
            log.debug('%s: %s' % (name, exc))         # not a scan failure
            found = set()
        log.verbose('%s: %d url(s)' % (name, len(found)))
        urls |= found
    if use_external:
        urls |= external(domain)

    # Two buckets so the cap spends itself on the more valuable half: a URL
    # that names its parameters beats one where the filename is a path
    # segment we still have to guess at.
    parameterised, handlers = set(), set()
    for url in urls:
        if not scope.allows(url) or not _useful(url):
            continue
        bucket = parameterised if urlparse(url).query else handlers
        bucket.add(normalise(url))

    kept = set(sorted(parameterised)[:limit])
    room = max(0, limit - len(kept))
    kept |= set(sorted(handlers)[:room])

    names = params_from_urls(kept)
    log.verbose('archives: %d parameterised url(s), %d path-handler url(s), '
                '%d distinct parameter name(s)'
                % (len(parameterised), min(len(handlers), room), len(names)))
    return sorted(kept), names
