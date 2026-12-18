"""Run settings, shared constants and the scan deadline.

Defaults are chosen for a bug-bounty run against production: a polite rate, a
bounded crawl, a bounded time budget, and a confirmation gate that spends
requests rather than accuracy.
"""
import random
import string
import threading
import time

TOOL = 'fiscanner'
VERSION = '1.0.0'

# --------------------------------------------------------------- constants --

USER_AGENTS = [
    'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) '
    'Chrome/124.0.0.0 Safari/537.36',
    'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) '
    'Chrome/123.0.0.0 Safari/537.36',
    'Mozilla/5.0 (X11; Linux x86_64; rv:125.0) Gecko/20100101 Firefox/125.0',
]

DEFAULT_HEADERS = {
    'User-Agent': USER_AGENTS[0],
    'Accept': 'text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8',
    'Accept-Language': 'en-US,en;q=0.9',
    'Accept-Encoding': 'gzip, deflate',
    'Connection': 'keep-alive',
}

# Headers that end up in a file path more often than they should: a download
# endpoint keyed on X-Original-URL, a template picked from Accept-Language, a
# theme resolved from a custom header.
INJECTABLE_HEADERS = [
    'X-Original-URL', 'X-Rewrite-URL', 'X-Forwarded-Host', 'Referer',
    'X-Forwarded-For', 'Accept-Language', 'X-Api-Version', 'X-Template',
]

NOISE_PARAMS = {
    'utm_source', 'utm_medium', 'utm_campaign', 'utm_term', 'utm_content',
    'utm_id', 'gclid', 'fbclid', 'msclkid', 'dclid', 'yclid', 'igshid',
    '_ga', '_gl', 'mc_cid', 'mc_eid', 'ref_src', 'ref_url', 'ck', 'cb',
    '_', '__cf_bm', 'csrf', 'csrf_token', 'csrfmiddlewaretoken', '_token',
    'authenticity_token', 'nonce', '_nonce', 'xsrf', 'timestamp', 'ts',
    'v', 'ver', 'cache', 'nocache', 'rand', 'random', 'sig', 'signature',
}

# What the *crawler* refuses to fetch as a page.  The wide reading: there is
# nothing to follow in a PDF or a zip.  Scripts are in here too - a bundle is
# fetched once, through `Crawler._read_scripts`, which mines it for parameter
# names; following it again as a link is a second request for a body the page
# parser then throws away.
STATIC_EXT = {
    'pdf', 'zip', 'gz', 'tar', 'rar', '7z', 'exe', 'dmg', 'apk', 'iso',
    'doc', 'docx', 'xls', 'xlsx', 'ppt', 'pptx', 'rtf', 'odt',
}

# The narrow reading of "static": front-end build output and images, the
# things a *browser* asked for.  Deliberately excludes the document and
# archive extensions in STATIC_EXT, because `/download/report.pdf` and
# `/export/data.csv` are file handlers that take a filename - the highest
# value shape this tool looks for - and treating them as assets is how both
# the archive filter and the path-segment factory threw them away.
#
# STATIC_EXT still governs what the *crawler* refuses to fetch, where the
# wider reading is right: there is nothing to parse in a PDF.
ASSET_EXT = {
    'css', 'scss', 'sass', 'less', 'js', 'mjs', 'cjs', 'jsx', 'ts', 'tsx',
    'map', 'wasm', 'png', 'jpg', 'jpeg', 'gif', 'svg', 'ico', 'webp', 'avif',
    'bmp', 'tiff', 'woff', 'woff2', 'ttf', 'eot', 'otf',
    'mp4', 'webm', 'mp3', 'wav', 'ogg', 'avi', 'mov', 'mkv', 'flac',
}

# Everything a browser asked for is also something the crawler has no reason
# to fetch as a page, so the wide set contains the narrow one.  Keeping them
# as two independent literals is how `.js` ended up missing from one of them.
STATIC_EXT |= ASSET_EXT


# Technique letters, for --technique.
TECHNIQUE_LETTERS = {
    'F': 'read',       # a canonical system file comes back, structure and all
    'W': 'wrapper',    # php://filter returns the application's own source
    'C': 'chain',      # iconv filter chain generates PHP that then executes
    'D': 'data',       # a data:// wrapper supplies the code
    'R': 'rfi',        # the server fetches - and maybe runs - a remote file
    'O': 'oracle',     # blind read, confirmed by predicting the file's bytes
}
DEFAULT_TECHNIQUES = 'FWCD'


# Fingerprints that say "this is PHP", which is what decides whether the
# wrapper techniques are worth a request.
PHP_HINTS = ('php', 'phpsessid', 'x-powered-by: php', 'laravel', 'symfony',
             'wordpress', 'wp-content', 'drupal', 'joomla', 'codeigniter',
             'yii', 'cakephp', 'magento', 'prestashop', 'moodle')


def token(length=8, alphabet=string.ascii_lowercase + string.digits):
    return ''.join(random.choice(alphabet) for _ in range(length))


class Deadline:
    """Per-target time budget.  Checked by the transport, so no phase can
    silently run past it."""

    def __init__(self, seconds):
        self.seconds = seconds or 0
        self.start = time.time()
        self.hit = False
        self.where = ''

    def expired(self):
        if not self.seconds:
            return False
        if time.time() - self.start >= self.seconds:
            self.hit = True
            return True
        return False

    def check(self, where=''):
        if self.expired():
            self.where = where or self.where
            raise TimeBudgetExceeded(where)

    def remaining(self):
        if not self.seconds:
            return None
        return max(0.0, self.seconds - (time.time() - self.start))


class TimeBudgetExceeded(Exception):
    pass


class Settings:
    """One scan's configuration."""

    def __init__(self, target, **kw):
        self.target = target

        # transport
        self.timeout = kw.get('timeout', 15)
        self.rate = kw.get('rate', 12)
        self.threads = kw.get('threads', 8)
        self.retries = kw.get('retries', 2)
        self.proxy = kw.get('proxy')
        self.headers = dict(DEFAULT_HEADERS)
        self.headers.update(kw.get('headers') or {})
        self.cookies = kw.get('cookies') or {}
        self.verify_tls = kw.get('verify_tls', False)
        self.random_agent = kw.get('random_agent', False)
        self.delay = kw.get('delay', 0.0)

        # scope
        self.include_subdomains = kw.get('include_subdomains', False)
        self.scope_hosts = kw.get('scope_hosts') or []

        # discovery
        self.level = kw.get('level', 2)
        self.max_urls = kw.get('max_urls', 200)
        self.crawl = kw.get('crawl', True)
        self.passive = kw.get('passive', False)
        self.passive_only = kw.get('passive_only', False)
        self.external_tools = kw.get('external_tools', False)
        self.mine = kw.get('mine', True)
        self.use_arjun = kw.get('use_arjun', False)
        self.use_parth = kw.get('use_parth', False)
        self.wordlist = kw.get('wordlist')
        self.wordlist_size = kw.get('wordlist_size', 'small')
        self.chunk_size = kw.get('chunk_size', 128)
        self.test_headers = kw.get('test_headers', False)
        self.test_cookies = kw.get('test_cookies', False)
        self.test_path = kw.get('test_path', True)
        self.url_only = kw.get('url_only', False)
        self.only_params = [name.strip().lower()
                            for name in (kw.get('only_params') or [])
                            if name.strip()]
        self.raw_request = kw.get('raw_request')
        if self.raw_request is not None:
            self.url_only = True
        if self.url_only:
            self.crawl = False
            self.mine = False
            self.passive = False
            self.passive_only = False
            self.external_tools = False
            self.use_arjun = False
            self.use_parth = False
            self.test_path = False
            if self.raw_request is None:
                self.test_headers = False
                self.test_cookies = False
            else:
                self.test_headers = True
                self.test_cookies = True

        # testing
        self.techniques = (kw.get('techniques') or DEFAULT_TECHNIQUES).upper()
        self.os_hint = kw.get('os_hint')               # unix | windows | None
        self.max_params = kw.get('max_params', 0)
        self.deep = kw.get('deep', False)              # walk the full matrix
        self.read_files = kw.get('read_files') or []    # extra paths to try
        self.skip_waf_bypass = kw.get('skip_waf_bypass', False)
        # Off unless asked: log poisoning writes a line to the target's access
        # log, the pearcmd gadget writes a file to /tmp, and the session route
        # writes a session file.  None of them are needed to prove the bug.
        self.aggressive = kw.get('aggressive', False)
        # Impact demonstration: once a read is proven, pull the files that
        # show how far it reaches.  Values are never printed, only their kind.
        self.impact = kw.get('impact', True)

        # out-of-band / rfi
        self.oob_domain = kw.get('oob_domain')
        self.rfi_url = kw.get('rfi_url')
        self.rfi_listen = kw.get('rfi_listen')

        # budget
        self.target_timeout = kw.get('target_timeout', 0)
        self.deadline = Deadline(self.target_timeout)
        self.max_requests = kw.get('max_requests', 0)
        self.stop = threading.Event()

        # output
        self.output = kw.get('output')
        self.quiet = kw.get('quiet', False)

    def wants(self, letter):
        return letter.upper() in self.techniques

    def pick_agent(self):
        if self.random_agent:
            return random.choice(USER_AGENTS)
        return self.headers.get('User-Agent', USER_AGENTS[0])
