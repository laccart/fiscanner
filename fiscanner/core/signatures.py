"""What a file looks like, and what a sink sounds like.

This file is the reason CONFIRMED means something in this tool.  A file
inclusion scanner that greps for the word "root" in a response will call every
user-directory listing a critical finding.  So nothing here matches a *word*:
every signature matches the **structure** of a specific file, and each one
carries the question a triager will ask - "how do you know that is
/etc/passwd and not a page that happens to say root?"

Three kinds of knowledge live here:

  READS      Per-file oracles.  Each one is a canonical file, a regex that
             only that file's internal format satisfies, and the number of
             independent lines that must satisfy it.  A signature is only
             allowed to fire on evidence that could not be written by an
             application: colon-separated account records with a uid-0 entry,
             an INI section header pair in a known order, a kernel version
             banner, a null-separated environment block.

  SINKS      The sentences a file-loading function writes when it fails.  They
             are never a finding on their own - an error message is not a file
             read - but they say *which* language and *which* function the
             parameter reaches, and most usefully they leak the concatenation:
             the directory the application prepends and the extension it
             appends.  Knowing both turns a brute-force sweep into two exact
             requests.

  SECRETS    Credential shapes, used only to say in the report that a file the
             scan read contained N credential-shaped values.  The values
             themselves are never stored and never printed.
"""
import base64
import binascii
import functools
import re

UNIX = 'unix'
WINDOWS = 'windows'
ANY = 'any'


_TAG = re.compile(r'<[^<>]{1,300}>')
_JSON_NEWLINE = re.compile(r'\\r\\n|\\n|\\r|\\t')
_QUOTE = re.compile(r'["\']')
_MAX_LINES = 4000
# Past this, the body is normalised in prefix only.  Building four rewritten
# copies of a ten-megabyte response costs more than it can possibly buy: a
# file read that is going to satisfy a signature does so in its first few
# lines, and a response that large is a download, not an inclusion.
_MAX_BODY = 2_000_000


@functools.lru_cache(maxsize=4)
def _cached_lines(text):
    return tuple(_candidate_lines_uncached(text))


def _candidate_lines(text):
    """`_candidate_lines_uncached`, memoised on the body.

    Every signature asks the same question of the same response, and
    `_signature_clean` asks it once per candidate payload.  Uncached, a large
    page turns the confirmation gate into minutes of regex work: measured at
    3.1 seconds for forty checks of a 2 MB body, against a budget of up to
    260 candidates times three baseline samples.

    CPython caches a string's hash on the object, so the key is free after
    the first call.  maxsize is deliberately tiny - the values hold whole
    response bodies alive.
    """
    if not text:
        return ()
    try:
        return _cached_lines(text)
    except TypeError:                                      # pragma: no cover
        return tuple(_candidate_lines_uncached(text))


def _candidate_lines_uncached(text):
    """Every reasonable reading of "a line" in a response body.

    A file's content almost never arrives on lines of its own.  It is inlined
    into HTML (`<pre>root:x:0:0:...`), into a JSON string (`"root:x:0:0...
    \\n..."`), into an attribute.  Every signature in this file is anchored
    with `^`, because that is what makes it a statement about a file's
    *format* rather than a substring search - and an anchor is useless if the
    line it should match begins with `<main>`.

    So the body is read three ways: as it came, with tags turned into line
    breaks, and with escaped newlines turned into real ones.  A signature
    that needs three records still needs three; it just gets to see them.
    """
    seen = set()
    out = []
    if len(text) > _MAX_BODY:
        text = text[:_MAX_BODY]
    forms = [text]
    if '<' in text:
        forms.append(_TAG.sub('\n', text))
    if '\\n' in text or '\\r' in text:
        unescaped = _JSON_NEWLINE.sub('\n', text)
        forms.append(unescaped)
        # A JSON string glues the first record to `{"content":"`, so the
        # unescaped form alone still hides it from a `^` anchor.  Quotes have
        # to become line breaks as well.
        forms.append(_QUOTE.sub('\n', unescaped))
    elif '"' in text:
        forms.append(_QUOTE.sub('\n', text))
    if '\x00' in text:
        # A null-separated file - /proc/self/environ, /proc/self/cmdline -
        # read as records.
        forms.append(text.replace('\x00', '\n'))
    for form in forms:
        for line in form.splitlines():
            line = line.strip('\r\x00 \t')
            if not line or line in seen:
                continue
            seen.add(line)
            out.append(line)
            if len(out) >= _MAX_LINES:
                return out
    return out


class Read:
    """One file, and the proof that we are looking at it.

    `pattern` is matched per line rather than against the whole body so that a
    single lucky substring in a minified bundle cannot satisfy a signature
    that asks for three records.
    """

    def __init__(self, name, path, pattern, needs=1, os_family=UNIX,
                 proves='', anchor=None, per_line=True, weight=0):
        self.name = name
        self.path = path
        self.pattern = re.compile(pattern, re.M)
        self.needs = needs
        self.os_family = os_family
        self.proves = proves
        # A second, stricter requirement: the body must also contain this, or
        # the signature does not fire.  This is what stops "looks like a
        # colon-separated list" from becoming "is /etc/passwd".
        self.anchor = re.compile(anchor, re.M) if anchor else None
        self.per_line = per_line
        self.weight = weight

    @property
    def self_proving(self):
        """Can a single match of this signature carry a finding on its own?

        Only for oracles that ask for an anchor *and* several independent
        records: three colon-separated account lines one of which is uid 0, a
        kernel version banner, two named INI sections.  For the looser ones -
        a single localhost line in /etc/hosts - the engine has to confirm a
        second, different file through the same parameter before it will call
        anything confirmed.
        """
        return bool(self.anchor) and (self.needs >= 2 or self.weight >= 7)

    def hits(self, text):
        """The lines of `text` that satisfy this signature."""
        if not text:
            return []
        if not self.per_line:
            # Record-oriented files - /proc/self/environ, /proc/self/cmdline -
            # are matched whole, against the bytes as they arrived, because
            # their separator *is* the null byte the normaliser would rewrite.
            if len(text) > _MAX_BODY:
                text = text[:_MAX_BODY]
            if self.anchor is not None and not self.anchor.search(text):
                return []
            found = self.pattern.findall(text)
            return [str(item) for item in found][:self.needs]

        # The anchor has to be checked against the same normalised lines the
        # pattern will see.  Checking it against the raw body instead is a
        # silent failure: `<pre>root:x:0:0:` does not start a line, so an
        # anchor of `^root:` rejects a perfectly good read of /etc/passwd
        # before the pattern is ever tried.
        lines = _candidate_lines(text)
        if self.anchor is not None:
            if not self.anchor.search('\n'.join(lines)):
                return []
        out = []
        for line in lines:
            if self.pattern.match(line) or self.pattern.search(line):
                out.append(line)
        return out

    def matches(self, text):
        return len(self.hits(text)) >= self.needs

    def evidence(self, text):
        """The lines to quote in the report, truncated and de-identified."""
        return [redact(line)[:180] for line in self.hits(text)[:3]]


# --------------------------------------------------------------- unix files --
# /etc/passwd is the canonical probe and gets the strictest oracle in the
# file: seven colon-separated fields, numeric uid and gid, and at least two
# distinct records, one of which is uid 0.  A page listing usernames does not
# satisfy that; the file cannot fail to.
_PASSWD_RECORD = (r'^[a-zA-Z_][a-zA-Z0-9_.$-]{0,31}:[^:\n]*:\d{1,7}:\d{1,7}:'
                  r'[^:\n]*:[^:\n]*:[^:\n]*$')
_PASSWD_ROOT = r'^root:[^:\n]*:0:0:'

_SHADOW_RECORD = (r'^[a-zA-Z_][a-zA-Z0-9_.$-]{0,31}:[^:\n]{0,200}:'
                  r'\d{0,6}:\d{0,6}:\d{0,6}:\d{0,6}:\d{0,6}:\d{0,6}:[^:\n]*$')

READS = [
    Read('/etc/passwd', '/etc/passwd', _PASSWD_RECORD, needs=3,
         anchor=_PASSWD_ROOT, weight=10,
         proves='the local account database, including the root entry'),

    Read('/etc/shadow', '/etc/shadow', _SHADOW_RECORD, needs=2,
         anchor=r'^root:[!*$][^:\n]*:', weight=12,
         proves='the local password hash database - readable only as root'),

    Read('/etc/group', '/etc/group',
         r'^[a-zA-Z_][a-zA-Z0-9_.-]{0,31}:[^:\n]*:\d{1,7}:[^:\n]*$', needs=3,
         anchor=r'^root:[^:\n]*:0:', weight=6,
         proves='the local group database'),

    Read('/etc/hosts', '/etc/hosts',
         r'^\s*(?:127\.0\.0\.1|::1)\s+\S+', needs=1,
         anchor=r'^\s*127\.0\.0\.1\s+', weight=5,
         proves='the static host table'),

    Read('/proc/version', '/proc/version',
         r'^Linux version \d+\.\d+[\w.+-]*\s', needs=1, weight=7,
         proves='the running kernel banner - the file is served straight '
                'from procfs, so nothing but a read of /proc could produce it'),

    Read('/etc/os-release', '/etc/os-release',
         r'^(?:NAME|ID|VERSION_ID|PRETTY_NAME)="?[\w .\-/()]+"?$', needs=3,
         anchor=r'^ID="?[a-z]', weight=5,
         proves='the distribution identity'),

    # /proc/self/environ is the highest-value read on a Linux target: it is
    # the web process's own environment, which is where deployment secrets
    # live.  It is also null-separated, so it is matched whole rather than per
    # line, and the anchor demands a CGI variable - an ordinary page cannot
    # carry SCRIPT_FILENAME next to PATH.
    Read('/proc/self/environ', '/proc/self/environ',
         r'(?:^|\x00)[A-Z_][A-Z0-9_]{2,40}=', needs=4, per_line=False,
         anchor=r'(?:SCRIPT_FILENAME|SERVER_SOFTWARE|DOCUMENT_ROOT|'
                r'GATEWAY_INTERFACE|SCRIPT_NAME|SERVER_PROTOCOL)=',
         weight=11,
         proves="the web process's own environment block, which is where "
                'deployment credentials are normally passed'),

    Read('/proc/self/cmdline', '/proc/self/cmdline',
         r'(?:/usr/(?:s?bin|local)|/bin/|php-fpm|httpd|nginx|node|python|java)',
         needs=1, per_line=False, weight=6,
         proves='the argument vector of the process serving the request'),

    Read('/proc/self/status', '/proc/self/status',
         r'^(?:Name|Pid|PPid|Uid|Gid|VmRSS):\s', needs=4, anchor=r'^Pid:\s+\d+',
         weight=6, proves='the process status block of the web process'),

    Read('/proc/net/tcp', '/proc/net/tcp',
         r'^\s*\d+:\s+[0-9A-F]{8}:[0-9A-F]{4}\s+[0-9A-F]{8}:[0-9A-F]{4}\s',
         needs=2, anchor=r'local_address\s+rem_address', weight=7,
         proves='the kernel socket table - every listening port and peer '
                'on the host, including services bound to localhost'),

    Read('/etc/issue', '/etc/issue', r'^\\?[SNlmrsv]|^[\w][\w .\-/()]{3,}$',
         needs=1, anchor=r'(?:Ubuntu|Debian|CentOS|Red Hat|Alpine|SUSE|'
                         r'Kernel \\r|\\n \\l)', weight=3,
         proves='the pre-login banner'),

    Read('/etc/fstab', '/etc/fstab',
         r'^\s*(?:/dev/\S+|UUID=\S+|LABEL=\S+|\S+:/\S*)\s+/\S*\s+\w+\s+\S+\s+\d\s+\d',
         needs=1, weight=4, proves='the filesystem mount table'),

    Read('/etc/crontab', '/etc/crontab',
         r'^(?:[\d*/,-]+\s+){5}\w+\s+\S+|^SHELL=/', needs=2,
         anchor=r'^(?:SHELL=|PATH=|# ?m h dom mon dow)', weight=5,
         proves='the system cron table'),

    Read('~/.ssh/id_rsa', None,
         r'^-----BEGIN (?:RSA |OPENSSH |EC |DSA )?PRIVATE KEY-----$', needs=1,
         anchor=r'-----END (?:RSA |OPENSSH |EC |DSA )?PRIVATE KEY-----',
         weight=12, proves='a complete SSH private key'),

    Read('/etc/apache2/apache2.conf', '/etc/apache2/apache2.conf',
         r'^\s*(?:ServerRoot|DocumentRoot|ErrorLog|IncludeOptional|'
         r'<Directory|LoadModule)\b', needs=3, weight=4,
         proves='the web server configuration, including its document root'),

    Read('/etc/nginx/nginx.conf', '/etc/nginx/nginx.conf',
         r'^\s*(?:worker_processes|events|http|server|include|'
         r'fastcgi_pass|listen)\b', needs=3, anchor=r'^\s*(?:http|events)\s*\{',
         weight=4, proves='the web server configuration'),

    Read('/etc/mysql/my.cnf', '/etc/mysql/my.cnf',
         r'^\s*\[(?:mysqld|client|mysql|mysqldump)\]\s*$', needs=1,
         weight=6, proves='the database server configuration'),
]

# ------------------------------------------------------------ windows files --
READS += [
    # win.ini is the Windows equivalent of /etc/passwd as a probe: it is
    # present on every version, it is world-readable, and its content is two
    # INI section headers that nothing else on a web page carries together.
    Read('C:\\Windows\\win.ini', 'C:/Windows/win.ini',
         r'^\s*\[(?:fonts|extensions|mci extensions|files|Mail|MCI Extensions'
         r'\.BAK)\]\s*$', needs=2, os_family=WINDOWS, weight=8,
         anchor=r'^\s*\[(?:fonts|extensions)\]\s*$',
         proves='a Windows system file outside the web root'),

    Read('C:\\Windows\\system.ini', 'C:/Windows/system.ini',
         r'^\s*\[(?:386Enh|drivers|mci)\]\s*$', needs=1, os_family=WINDOWS,
         anchor=r'for 16-bit app support|^\s*\[drivers\]', weight=8,
         proves='a Windows system file outside the web root'),

    Read('C:\\boot.ini', 'C:/boot.ini',
         r'^\s*\[(?:boot loader|operating systems)\]\s*$', needs=1,
         os_family=WINDOWS, anchor=r'multi\(0\)disk\(0\)|\[boot loader\]',
         weight=8, proves='the boot configuration of a legacy Windows host'),

    Read('drivers/etc/hosts', 'C:/Windows/System32/drivers/etc/hosts',
         r'^\s*(?:127\.0\.0\.1|::1)\s+\S+|^#\s*Copyright \(c\) \d+ Microsoft',
         needs=1, os_family=WINDOWS,
         anchor=r'Microsoft Corp|127\.0\.0\.1\s+localhost', weight=6,
         proves='the static host table'),

    Read('C:\\Windows\\win.ini (php)', 'C:/Windows/php.ini',
         r'^\s*(?:\[PHP\]|engine\s*=|extension_dir\s*=|'
         r'allow_url_include\s*=)', needs=2, os_family=WINDOWS, weight=6,
         proves='the PHP configuration, including its inclusion settings'),

    Read('web.config', 'web.config',
         r'^\s*<(?:configuration|system\.web|appSettings|connectionStrings)\b',
         needs=2, os_family=WINDOWS, anchor=r'<configuration>', weight=7,
         proves='the application configuration, which normally carries the '
                'database connection string'),
]


# ------------------------------------------------- families, not filenames --
# Log files, dotenv files and source files have no single canonical path, so
# they cannot have a per-path oracle.  They do have formats, and these are
# them.  Used only by the impact layer, which needs to answer "did that path
# really come back?" for a file it has no signature for - and whose only
# other option would be to accept the application's own error page as a read.
FAMILIES = [
    (re.compile(r'access[_.]?log|u_ex\d+\.log|\baccess\.log$', re.I),
     Read('a web server access log', None,
          r'^\S+ \S+ \S+ \[\d{1,2}/\w{3}/\d{4}(?::\d{2}){3}[^\]]*\]\s+'
          r'"(?:GET|POST|HEAD|PUT|DELETE|OPTIONS|PATCH)[^"]*"\s+\d{3}\s',
          needs=1, weight=9,
          anchor=r'"(?:GET|POST|HEAD)\s+/',
          proves='a web server access log in combined log format')),

    (re.compile(r'error[_.]?log', re.I),
     Read('a web server error log', None,
          r'^\[(?:\w{3} \w{3} \d{2} [\d:.]+ \d{4}|\d{4}-\d{2}-\d{2})'
          r'[^\]]*\]\s*\[',
          needs=1, weight=8, anchor=r'\]\s*\[(?:\w+:)?(?:error|warn|notice)',
          proves='a web server error log')),

    (re.compile(r'(?:^|[\\/])\.env$|\.env\.(?:local|production)$', re.I),
     Read('a dotenv file', None, r'^[A-Z][A-Z0-9_]{2,40}=\S*$', needs=3,
          weight=10,
          anchor=r'^(?:APP_(?:KEY|ENV|DEBUG)|DB_(?:HOST|DATABASE|USERNAME|'
                 r'PASSWORD)|MAIL_|REDIS_|AWS_|SECRET_KEY)',
          proves='a deployment environment file, which is where application '
                 'secrets are kept')),

    (re.compile(r'\.(?:pem|key|crt)$|id_(?:rsa|dsa|ecdsa|ed25519)$', re.I),
     Read('a private key file', None,
          r'^-----BEGIN (?:RSA |OPENSSH |EC |DSA |ENCRYPTED )?PRIVATE KEY-----$',
          needs=1, weight=12,
          anchor=r'-----END (?:RSA |OPENSSH |EC |DSA |ENCRYPTED )?PRIVATE KEY-----',
          proves='a complete private key')),

    (re.compile(r'applicationHost\.config$|web\.config$', re.I),
     Read('an IIS configuration file', None,
          r'^\s*<(?:configuration|system\.webServer|sites|appSettings)\b',
          needs=2, os_family=WINDOWS, weight=7, anchor=r'<configuration',
          proves='the web server configuration')),

    (re.compile(r'my\.cnf$|\.ini$', re.I),
     Read('an INI configuration file', None, r'^\s*\[[\w .-]+\]\s*$', needs=2,
          weight=4, anchor=r'^\s*\[[\w .-]+\]\s*$',
          proves='a configuration file')),
]


def generic_for(path):
    """The format oracle for a file whose exact path has no signature."""
    text = str(path or '')
    for pattern, read in FAMILIES:
        if pattern.search(text):
            return read
    return None


def for_os(os_family=None):
    if not os_family or os_family == ANY:
        return list(READS)
    return [read for read in READS if read.os_family == os_family]


def identify(text, os_family=None):
    """Which known file - if any - is this response carrying?

    Returns the heaviest match, because a body that satisfies both
    /etc/passwd and /etc/group is /etc/passwd with the group file appended by
    a template, not the other way round.
    """
    best = None
    for read in for_os(os_family):
        if read.matches(text):
            if best is None or read.weight > best.weight:
                best = read
    return best


# ------------------------------------------------------------------- sinks --
class Sink:
    """A file-loading function's own complaint, and what it tells us."""

    def __init__(self, language, function, pattern, wrappers=False):
        self.language = language
        self.function = function
        self.pattern = re.compile(pattern, re.I)
        # Does this language support the php:// wrapper family?  Decides
        # whether the wrapper techniques are worth a single request.
        self.wrappers = wrappers


# The order matters: the PHP messages that name a *function* come before the
# generic "no such file" so the more specific reading wins.
# PHP writes the same failure two ways and a scanner has to know both:
#   Warning: include(/var/www/pages/x.php): failed to open stream: ...
#   Warning: include(): Failed opening '/var/www/pages/x.php' for inclusion
# The first names the path inside the parentheses, the second leaves them
# empty and quotes the path afterwards.  Matching only the empty-parentheses
# form - which is the easy regex to write - misses every `fopen()`,
# `file_get_contents()` and `readfile()` sink, because those only ever
# produce the first form.
_PHP_INCLUDE = r"(?:include|include_once|require|require_once)"
_PHP_READER = (r"(?:file_get_contents|fopen|readfile|file|highlight_file|"
               r"show_source|parse_ini_file|simplexml_load_file|getimagesize|"
               r"md5_file|sha1_file|hash_file|filesize|filemtime|is_file|"
               r"file_exists|finfo::file|SplFileObject|fpassthru|fgets|fread)")
_PHP_FAIL = r"(?:Failed opening|failed to open stream)"

SINKS = [
    Sink('php', 'include',
         _PHP_INCLUDE + r"\s*\([^)\n]{0,400}\)\s*(?:\[[^\]]*\])?\s*:\s*"
         + _PHP_FAIL, wrappers=True),
    Sink('php', 'file_get_contents',
         _PHP_READER + r"\s*\([^)\n]{0,400}\)\s*(?:\[[^\]]*\])?\s*:\s*"
         + _PHP_FAIL, wrappers=True),
    Sink('php', 'stream',
         r"failed to open stream:\s*(?:No such file or directory|"
         r"Permission denied|Operation not permitted|"
         r"no suitable wrapper could be found)", wrappers=True),
    Sink('php', 'open_basedir',
         r"open_basedir restriction in effect", wrappers=True),
    Sink('php', 'allow_url_include',
         r"URL file-access is disabled in the server configuration|"
         r"http:// wrapper is disabled in the server configuration",
         wrappers=True),
    Sink('php', 'unsupported-wrapper',
         r"Unable to find the wrapper \"([\w.+-]+)\"", wrappers=True),
    Sink('java', 'FileInputStream',
         r"java\.io\.FileNotFoundException:\s*(\S+)|"
         r"java\.nio\.file\.NoSuchFileException:\s*(\S+)|"
         r"java\.nio\.file\.AccessDeniedException:"),
    Sink('node', 'fs',
         r"ENOENT:\s*no such file or directory,\s*(?:open|stat|lstat|access)\s*'([^']*)'|"
         r"EISDIR:\s*illegal operation on a directory|"
         r"EACCES:\s*permission denied,\s*open\s*'([^']*)'"),
    Sink('python', 'open',
         r"FileNotFoundError:\s*\[Errno 2\]\s*No such file or directory:\s*'([^']*)'|"
         r"IOError:\s*\[Errno 2\][^:]*:\s*'([^']*)'|"
         r"IsADirectoryError:|PermissionError:\s*\[Errno 13\]"),
    Sink('python', 'jinja',
         r"jinja2\.exceptions\.TemplateNotFound:\s*(\S+)"),
    Sink('ruby', 'File',
         r"Errno::ENOENT[^\n]*No such file or directory\s*@?[^\n]*?-\s*([^\s\n]+)"),
    Sink('dotnet', 'File',
         r"System\.IO\.(?:FileNotFoundException|DirectoryNotFoundException):"
         r"[^\n]*?'([^']*)'|Could not find (?:file|a part of the path)\s*'([^']*)'"),
    Sink('perl', 'open',
         r"Can't open(?: file)? '?([^']*)'?:\s*No such file or directory|"
         r"Died at [^\s]+ line \d+"),
    Sink('go', 'os.Open',
         r"open ([^\s:]+): no such file or directory"),
]


def sink_hits(text):
    """Every file-loading complaint on the page, most specific first."""
    if not text:
        return []
    out = []
    for sink in SINKS:
        match = sink.pattern.search(text)
        if match:
            out.append((sink, match.group(0)[:300]))
    return out


# The absolute path the error leaks, and the extension the application glued
# on.  Between them they describe the concatenation the code performs, which
# is what turns a sweep into two exact requests.
_QUOTED_PATH = re.compile(
    r"""(?:Failed opening|failed to open stream[^']*|no such file or directory,?\s*
        (?:open|stat)|Could not find file|TemplateNotFound:)\s*
        ['\"]?([A-Za-z]:[\\/][^\s'\"<>()]{2,300}|/[^\s'\"<>()]{2,300})['\"]?""",
    re.I | re.X)
_ANY_ABS_PATH = re.compile(
    r"""['\"(]((?:[A-Za-z]:[\\/]|/)(?:[^\s'\"<>()*?]{2,300}?))['\")]""")
# PHP with html_errors=On - the default for a browser-facing server - wraps
# the path and the line number in <b> tags, so a regex that expects them side
# by side finds nothing on exactly the targets that talk the most.
_IN_FILE = re.compile(
    r"\sin\s+(?:</?[^<>]{1,40}>\s*)*"
    r"((?:[A-Za-z]:[\\/]|/)[^\s:<>'\"]{2,300}?)"
    r"\s*(?:</?[^<>]{1,40}>\s*)*on line\s*(?:</?[^<>]{1,40}>\s*)*(\d+)", re.I)


def leaked_path(text, needle=None):
    """The path a failing sink named.

    `needle` is the value the scan just sent.  When it is given, only a path
    that actually contains it is returned: a page that prints its own
    __FILE__ in a footer would otherwise look like a leak of our path, and
    everything derived from it - the prefix, the appended extension - would
    be wrong.
    """
    if not text:
        return None
    for pattern in (_QUOTED_PATH, _ANY_ABS_PATH):
        for match in pattern.finditer(text):
            path = (match.group(1) or '').strip()
            if len(path) < 3:
                continue
            if needle and str(needle)[:40] not in path:
                continue
            return path
    return None


def script_path(text):
    """The absolute path of the *script* that raised the error, and its line.

    PHP appends " in /var/www/html/index.php on line 12" to every warning.
    That is the document root plus the entry point, for free, and it is what
    a report needs in order to name the vulnerable line.
    """
    match = _IN_FILE.search(text or '')
    if not match:
        return None, None
    return match.group(1), int(match.group(2))


def concatenation(sent, leaked):
    """What the application put in front of and behind our value.

    Returns (prefix, suffix).  `/var/www/html/pages/../../etc/passwd.php`
    against a sent value of `../../etc/passwd` gives
    ('/var/www/html/pages/', '.php') - the two facts that decide whether a
    payload needs a traversal depth, a null byte, or neither.
    """
    if not sent or not leaked:
        return '', ''
    sent = str(sent)
    index = leaked.find(sent)
    if index < 0:
        # The path may have been normalised on the way into the message.
        collapsed = sent.replace('\\', '/')
        index = leaked.replace('\\', '/').find(collapsed)
        if index < 0:
            return '', ''
        sent = collapsed
        leaked = leaked.replace('\\', '/')
    return leaked[:index], leaked[index + len(sent):]


# ------------------------------------------------------------------ base64 --
_B64 = re.compile(r'[A-Za-z0-9+/]{40,}={0,2}')
_B64_URLSAFE = re.compile(r'[A-Za-z0-9_-]{40,}={0,2}')


def b64_blobs(text, limit=6):
    """Long base64 runs in a response, longest first.

    A php://filter read comes back as one very long unbroken run, which is
    not a shape ordinary page content has.  The candidates are tried longest
    first so a CSRF token never gets decoded ahead of the file.
    """
    if not text:
        return []
    found = set(_B64.findall(text)) | set(_B64_URLSAFE.findall(text))
    return sorted(found, key=len, reverse=True)[:limit]


def b64_decode(blob):
    """Decode a candidate, tolerating the padding a page may have eaten."""
    if not blob:
        return None
    cleaned = re.sub(r'\s+', '', str(blob))
    if len(cleaned) < 16:
        return None
    for translate in (False, True):
        candidate = (cleaned.replace('-', '+').replace('_', '/')
                     if translate else cleaned)
        for cut in range(0, 4):
            body = candidate[:len(candidate) - cut] if cut else candidate
            body += '=' * (-len(body) % 4)
            try:
                raw = base64.b64decode(body, validate=False)
            except (binascii.Error, ValueError):
                continue
            if len(raw) < 12:
                continue
            return raw
    return None


def printable_ratio(raw):
    """How much of a decoded blob is text.  Source code is ~all text."""
    if not raw:
        return 0.0
    good = sum(1 for byte in raw
               if 32 <= byte < 127 or byte in (9, 10, 13, 0))
    return good / float(len(raw))


def as_text(raw):
    if raw is None:
        return ''
    if isinstance(raw, str):
        return raw
    return raw.decode('utf-8', 'replace')


# Server-side code that a client must never see.  A base64 blob that decodes
# to any of these is source disclosure, whatever the file was called.
_SOURCE_MARKS = [
    (r'<\?php\b', 'PHP open tag'),
    (r'<\?=', 'PHP short echo tag'),
    (r'<%@\s*(?:page|Page)\b', 'JSP/ASPX page directive'),
    (r'<%[!=@]?\s*\w', 'JSP/ASP scriptlet'),
    (r'^\s*#!/usr/bin/(?:env\s+)?(?:python|perl|ruby|node|bash|sh)',
     'interpreter shebang'),
    (r'\brequire\s*\(\s*[\'"]', 'server-side require()'),
    (r'\bmysqli?_connect\s*\(|\bnew\s+PDO\s*\(|\bDB_(?:HOST|USER|PASSWORD|NAME)\b',
     'database connection code'),
]
_SOURCE_MARKS = [(re.compile(p, re.I | re.M), label) for p, label in _SOURCE_MARKS]


def source_marks(text):
    """Which server-side language constructs a decoded blob contains."""
    out = []
    for pattern, label in _SOURCE_MARKS:
        if pattern.search(text or ''):
            out.append(label)
    return out


# ----------------------------------------------------------------- secrets --
# Used for one sentence in the report - "the file contained N credential-
# shaped values" - and for nothing else.  No value that matches is stored,
# logged or printed.
_SECRETS = [
    (re.compile(r'(?:DB_PASS(?:WORD)?|DATABASE_PASSWORD|MYSQL_(?:ROOT_)?PASSWORD|'
                r'POSTGRES_PASSWORD|REDIS_PASSWORD)\s*[:=]\s*\S+', re.I),
     'database password'),
    (re.compile(r'(?:AWS_SECRET_ACCESS_KEY|AWS_ACCESS_KEY_ID)\s*[:=]\s*\S+', re.I),
     'AWS credential'),
    (re.compile(r'AKIA[0-9A-Z]{16}'), 'AWS access key id'),
    (re.compile(r'(?:SECRET_KEY|APP_KEY|JWT_SECRET|SESSION_SECRET|'
                r'ENCRYPTION_KEY)\s*[:=]\s*\S{8,}', re.I),
     'application signing key'),
    (re.compile(r'(?:api[_-]?key|api[_-]?secret|client[_-]?secret|'
                r'access[_-]?token)\s*[:=]\s*[\'"]?[\w.\-]{12,}', re.I),
     'API credential'),
    (re.compile(r'(?:mysql|postgres(?:ql)?|mongodb(?:\+srv)?|redis|amqp)://'
                r'[^\s:@/]+:[^\s:@/]+@', re.I),
     'connection string with an inline password'),
    (re.compile(r'-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----'),
     'private key'),
    (re.compile(r'\$(?:1|2[aby]|5|6|y)\$[./A-Za-z0-9$]{12,}'), 'password hash'),
]


def secret_kinds(text):
    """The *kinds* of credential a read file contained.  Never the values."""
    out = []
    for pattern, label in _SECRETS:
        if pattern.search(text or '') and label not in out:
            out.append(label)
    return out


# ------------------------------------------------------------------ redact --
_REDACT = [
    # An /etc/passwd line is quoted in the report as proof, but the hash
    # field of an /etc/shadow line is not - proving the file was readable does
    # not require shipping the hashes to a bug tracker.
    (re.compile(r'^([a-zA-Z_][\w.$-]{0,31}:)(\$[^:\n]{10,})(:.*)$'),
     r'\1$<redacted>\3'),
    (re.compile(r'((?:pass(?:word)?|secret|token|key)\s*[:=]\s*)'
                r'([\'"]?)([^\s\'"]{4,})', re.I), r'\1\2<redacted>'),
    (re.compile(r'(-----BEGIN [A-Z ]*PRIVATE KEY-----)[\s\S]*'),
     r'\1 <redacted>'),
    (re.compile(r'((?:mysql|postgres(?:ql)?|mongodb(?:\+srv)?|redis)://'
                r'[^\s:@/]+:)[^\s:@/]+(@)', re.I), r'\1<redacted>\2'),
]


def redact(text):
    """Make one line safe to paste into a report."""
    out = str(text or '')
    for pattern, replacement in _REDACT:
        out = pattern.sub(replacement, out)
    return out.replace('\x00', '\\0')
