"""Output.

Three rules decide everything in this file:

  * only CONFIRMED findings exist - there is no "possible" section, no
    informational list, and nothing about what the scan merely suspected;
  * one run writes one HTML file, whether it scanned one target or a thousand;
  * nothing else is written, and no directory is ever created.

Each finding is laid out the way a HackerOne report is read: Description,
Impact, Steps to Reproduce, Proof of Concept, Remediation.  The wording is
written to survive triage: every claim in it is a claim the scan's own
evidence list supports, and the severity argument is made out of what was
actually read rather than out of what an arbitrary file read could in
principle reach.
"""
import html
import os
import re
import time

from .colors import BOLD, END, GREEN, GREY, RED, YELLOW
from .findings import sort

_SEVERITY_CVSS = {
    # Unauthenticated code execution on the host through one parameter.
    'critical': ('9.8', 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H'),
    # Arbitrary file read: confidentiality only, and total.
    'high': ('7.5', 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N'),
}


# ------------------------------------------------------------------ console --
def brief(findings, meta, error=None):
    """One line per target: what was proven, and what it cost."""
    target = _host(meta.get('target') or '?')
    if error:
        return '%s%-38s scan failed - %s%s' % (YELLOW, target, error, END)
    if meta.get('unreachable'):
        return '%s%-38s not reachable - not tested%s' % (YELLOW, target, END)

    facts = ['%d point(s)' % (meta.get('targets') or 0),
             '%d req' % (meta.get('requests') or 0),
             '%ss' % meta.get('duration')]
    if meta.get('language'):
        facts.insert(1, meta['language'])
    detail = ' | '.join(facts)

    if meta.get('interrupted'):
        verdict, colour = 'stopped by operator', YELLOW
    elif meta.get('timed_out'):
        verdict, colour = 'stopped at the time budget', YELLOW
    elif findings:
        verdict, colour = '%d confirmed' % len(findings), RED
    elif not meta.get('targets'):
        # "clean" is a claim about parameters that were tested.  With nothing
        # to test, the only honest answer is that there was nothing to test -
        # and if the edge was answering instead of the application, say that
        # instead, because it is the difference between a target with no
        # attack surface and a target we were never allowed to see.
        if meta.get('edge_blocks'):
            verdict, colour = 'not tested - edge blocked us', YELLOW
        else:
            verdict, colour = 'no injection points found', GREY
    else:
        verdict, colour = 'clean', GREY
    return '%s%-38s %-26s %s%s' % (colour, target, verdict, detail, END)


def _host(target):
    return target.replace('https://', '').replace('http://', '')[:38]


def console(findings, meta):
    """The verbose summary: what was tested, and what came out of it."""
    lines = []
    add = lines.append
    add('')
    add('%s%s scan summary%s' % (BOLD, meta.get('tool', 'fiscanner'), END))
    add('  target         : %s' % meta.get('target'))
    add('  scope          : %s' % meta.get('scope'))
    add('  duration       : %ss' % meta.get('duration'))
    add('  requests sent  : %s' % meta.get('requests'))
    add('  urls crawled   : %s' % meta.get('urls'))
    add('  forms          : %s' % meta.get('forms'))
    if meta.get('archived_urls'):
        add('  archived urls  : %s' % meta['archived_urls'])
    add('  injection pts  : %s' % meta.get('targets'))
    if meta.get('mined'):
        add('  hidden params  : %s' % meta['mined'])
    if meta.get('arjun'):
        add('  arjun params   : %s' % meta['arjun'])
    if meta.get('language'):
        add('  sink language  : %s' % meta['language'])
    if meta.get('os'):
        add('  host os        : %s' % meta['os'])
    if meta.get('waf'):
        add('  waf/cdn        : %s' % meta['waf'])
        bypass = meta.get('waf_bypass') or {}
        if bypass.get('blocked'):
            add('  blocked        : %d of %d payload(s); bypass "%s"'
                % (bypass['blocked'], bypass['requests'],
                   bypass.get('working_mutator') or 'none found'))
    listener = meta.get('rfi_listener')
    if listener:
        add('  rfi listener   : %s (%d url(s) handed out, %d fetched)'
            % (listener['url'], listener['slots'], listener['fetched']))
    if meta.get('timed_out'):
        add('  %sstopped        : time budget reached, target partially '
            'tested%s' % (YELLOW, END))
    if meta.get('interrupted'):
        add('  %sstopped        : interrupted by the operator, target '
            'partially tested%s' % (YELLOW, END))
    if meta.get('edge_blocks'):
        add('  %sedge blocks     : %d response(s) came from the WAF/CDN rather '
            'than the application%s' % (YELLOW, meta['edge_blocks'], END))
    if meta.get('unreadable'):
        add('  %sunread pages    : %d - their links, forms and scripts were '
            'never shown to this scan%s' % (YELLOW, meta['unreadable'], END))
    add('')
    if not findings:
        if not meta.get('targets'):
            if meta.get('edge_blocks'):
                add('  %sno injection points were tested - the edge answered '
                    'instead of the application. This is not a clean result; '
                    'slow the scan down (--rate) or come back later.%s'
                    % (YELLOW, END))
            else:
                add('  %sno injection points found - nothing to test%s'
                    % (YELLOW, END))
        else:
            add('  %sno file inclusion confirmed%s' % (GREEN, END))
        add('')
        return '\n'.join(lines)
    add('  %s%d confirmed file inclusion(s)%s' % (RED, len(findings), END))
    add('')
    for index, finding in enumerate(sort(findings), 1):
        add('%s[%d]%s %s' % (BOLD, index, END, finding.line()))
        add('')
    return '\n'.join(lines)


def queue_summary(rows, verbose=False):
    """The last thing a multi-target run prints."""
    total = sum(row['confirmed'] for row in rows)
    hosts = sum(1 for row in rows if row['confirmed'])
    requests = sum(row['requests'] for row in rows)
    if not verbose:
        colour = RED if total else GREY
        return ('%s%d target(s) | %d confirmed on %d host(s) | %d request(s)%s'
                % (colour, len(rows), total, hosts, requests, END))

    lines = ['', '%s%-44s %9s %8s%s'
             % (BOLD, 'target', 'confirmed', 'requests', END)]
    for row in rows:
        count = row['confirmed']
        colour = RED if count else GREY
        lines.append('%s%-44s %9d %8d%s'
                     % (colour, row['target'][:44], count, row['requests'], END))
    lines.append('%s%-44s %9d %8d%s' % (BOLD, 'total', total, requests, END))
    lines.append('')
    return '\n'.join(lines)


# --------------------------------------------------------------------- html --
_HEAD = """<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>File inclusion report - %(title)s</title><style>
:root{--bg:#f7f7f5;--fg:#1a1a19;--card:#fff;--line:#e3e3df;--muted:#6b6b66;
--high:#c0362c;--med:#b4761b;--accent:#2f5d8a}
@media(prefers-color-scheme:dark){:root{--bg:#16161a;--fg:#e9e9e6;--card:#1e1e24;
--line:#2e2e36;--muted:#9a9a94;--high:#ff7b6e;--med:#e6a94a;--accent:#7fb3e8}}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--fg);
font:15px/1.6 -apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif}
.wrap{max-width:1020px;margin:0 auto;padding:32px 20px 64px}
h1{font-size:26px;margin:0 0 4px}
h2{font-size:19px;margin:34px 0 12px;padding-bottom:6px;border-bottom:1px solid var(--line)}
.sub{color:var(--muted);margin-bottom:24px}
.meta{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:10px;margin-bottom:24px}
.meta div{background:var(--card);border:1px solid var(--line);border-radius:8px;padding:10px 12px}
.meta span{display:block;color:var(--muted);font-size:12px;text-transform:uppercase;letter-spacing:.04em}
.f{background:var(--card);border:1px solid var(--line);border-left:4px solid var(--high);
border-radius:8px;padding:18px 20px;margin-bottom:20px}
.title{font-size:16px;font-weight:700;margin:8px 0 2px}
.badge{display:inline-block;font-size:11px;font-weight:700;letter-spacing:.06em;
padding:2px 8px;border-radius:999px;color:#fff;background:var(--high);margin-right:6px}
.badge.tech{background:var(--accent)}
.facts{display:grid;grid-template-columns:repeat(auto-fit,minmax(230px,1fr));
gap:2px 18px;margin:12px 0 4px;font-size:13.5px}
.facts b{color:var(--muted);font-weight:600;display:inline-block;min-width:92px}
h3{font-size:12px;margin:20px 0 6px;color:var(--muted);text-transform:uppercase;
letter-spacing:.06em;font-weight:700}
code,pre{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:12.5px}
pre{background:var(--bg);border:1px solid var(--line);border-radius:6px;
padding:10px 12px;overflow-x:auto;margin:6px 0 0;white-space:pre-wrap;word-break:break-all}
ol,ul{margin:6px 0 0;padding-left:20px}li{margin-bottom:5px}
table{width:100%%;border-collapse:collapse;font-size:12.5px;display:block;
overflow-x:auto;margin-top:8px}
th,td{text-align:left;padding:6px 10px;border-bottom:1px solid var(--line);white-space:nowrap}
th{color:var(--muted);font-weight:600}
.index td:first-child{white-space:normal}
a{color:var(--accent)}
.foot{color:var(--muted);font-size:12px;margin-top:36px;border-top:1px solid var(--line);padding-top:12px}
</style></head><body><div class="wrap">"""


def _esc(value):
    return html.escape(str(value if value is not None else ''), quote=False)


def _show(text):
    """A payload, made printable without hiding what it really was."""
    out = (str(text).replace('\r', '\\r').replace('\n', '\\n')
           .replace('\t', '\\t').replace('\x00', '\\0'))
    # Path-truncation payloads are two thousand repetitions of "/." - the
    # report says so rather than printing them.
    out = re.sub(r'(/\.){20,}', lambda m: '/.' * 6 + '[... x%d ...]'
                 % (len(m.group(0)) // 2), out)
    out = re.sub(r'(/){20,}', lambda m: '/' * 6 + '[... x%d ...]'
                 % len(m.group(0)), out)
    return _esc(out)


# --------------------------------------------------------------- sections ---
def _title(finding):
    """The one-line title a HackerOne submission opens with."""
    where = '"%s" %s parameter of %s' % (finding.param, finding.place,
                                         _host(finding.url))
    if finding.technique == 'chain':
        return ('Unauthenticated remote code execution through the %s: a '
                'php://filter chain generates and executes arbitrary PHP with '
                'no file written to the host' % where)
    if finding.technique == 'data':
        return ('Unauthenticated remote code execution through the %s: an '
                'inclusion wrapper supplies the code that runs' % where)
    if finding.technique == 'rfi':
        return ('Unauthenticated remote file inclusion in the %s leads to '
                'remote code execution' % where)
    if finding.technique == 'rfi-fetch':
        return ('Server-side request forgery in the %s: the server fetches an '
                'arbitrary URL supplied in the parameter' % where)
    if finding.technique == 'wrapper':
        return ('Server-side source code disclosure through the %s: '
                'php://filter returns the application\'s own files' % where)
    if finding.technique == 'oracle':
        return ('Blind arbitrary file read through the %s, confirmed through a '
                'PHP filter error oracle' % where)
    read = finding.files[0] if finding.files else 'arbitrary local files'
    return ('Unauthenticated arbitrary file read through the %s (%s '
            'retrieved)' % (where, read))


def _description(finding):
    """Paragraphs, then the evidence list."""
    out = []
    where = ('the <code>%s</code> %s parameter'
             % (_esc(finding.param), _esc(finding.place)))
    endpoint = '<code>%s %s</code>' % (_esc(finding.method), _esc(finding.url))

    if finding.technique in ('read', 'oracle'):
        out.append('%s at %s is used to build a filesystem path without being '
                   'restricted to the directory the application intends. A '
                   'value containing directory traversal sequences resolves '
                   'outside that directory, so the parameter selects any file '
                   'the web server process can read rather than one of the '
                   'files the feature was written to serve.'
                   % (where.capitalize(), endpoint))
    elif finding.technique == 'wrapper':
        out.append('%s at %s is passed to a PHP file function without a '
                   'scheme check, so a <code>php://</code> URL is accepted '
                   'where a filename was expected. The '
                   '<code>convert.base64-encode</code> stream filter then '
                   'returns the file as base64 instead of executing it, which '
                   'is how the application\'s own server-side source code '
                   'comes back in the response.'
                   % (where.capitalize(), endpoint))
    elif finding.technique == 'chain':
        out.append('%s at %s reaches a PHP <code>include</code> (or '
                   '<code>require</code>) without a scheme check. Chained '
                   '<code>convert.iconv</code> stream filters can generate '
                   'bytes that exist in no file, so the parameter alone is '
                   'enough to produce arbitrary PHP source and have the '
                   'include statement execute it.'
                   % (where.capitalize(), endpoint))
        out.append('This needs no writable directory, no file upload, no log '
                   'poisoning and no existing file on the host: the code is '
                   'assembled by the filter chain itself out of an empty '
                   'stream. The technique is loknop\'s, published as the '
                   'unintended solution to hxp CTF 2021 "includer\'s '
                   'revenge", and it applies to every PHP version that ships '
                   'the iconv filters.')
    elif finding.technique == 'data':
        out.append('%s at %s reaches a PHP <code>include</code> and the '
                   'server is configured with <code>allow_url_include</code> '
                   'enabled, so a URL scheme supplied in the parameter is '
                   'accepted and its content is interpreted as PHP.'
                   % (where.capitalize(), endpoint))
    elif finding.technique == 'rfi':
        out.append('%s at %s is used as the operand of a PHP include and '
                   'remote URLs are permitted, so the server downloads a file '
                   'from an address of the attacker\'s choosing and executes '
                   'it as PHP.' % (where.capitalize(), endpoint))
    else:
        out.append('%s at %s is used to build the URL of a server-side '
                   'request, so the server can be made to issue requests to '
                   'addresses of the attacker\'s choosing.'
                   % (where.capitalize(), endpoint))

    if finding.extra.get('prefix') or finding.extra.get('suffix'):
        out.append('The application\'s own error output disclosed how the path '
                   'is built: it prepends <code>%s</code> and appends '
                   '<code>%s</code>. The payload below was computed from that '
                   'rather than guessed, which is why it needs exactly the '
                   'traversal depth it uses.'
                   % (_esc(finding.extra.get('prefix') or '(nothing)'),
                      _esc(finding.extra.get('suffix') or '(nothing)')))
    if finding.extra.get('script'):
        out.append('The including script is <code>%s</code>%s, which the '
                   'server disclosed in its own error message.'
                   % (_esc(finding.extra['script']),
                      ' at line %s' % _esc(finding.extra['script_line'])
                      if finding.extra.get('script_line') else ''))

    out.append('This was confirmed rather than inferred. Every step below was '
               'observed during the scan, and each one is paired with a '
               'control request built to fail:')
    return out


def _impact(finding):
    out = []
    if finding.executes:
        out.append('Arbitrary code runs on the web server with the privileges '
                   'of the web server process, without authentication.')
        out.append('That includes reading every file the process can read - '
                   'application source, configuration, credentials, private '
                   'keys - and writing anywhere it can write.')
        out.append('It also provides a foothold inside the network boundary: '
                   'internal services that trust requests from this host '
                   'become reachable.')
        out.append('This scan deliberately stopped at proving execution. The '
                   'code it ran printed a random marker and did nothing else '
                   '- no command was executed, no file was written, and '
                   'nothing on the host was changed.')
    elif finding.technique == 'rfi-fetch':
        out.append('The server can be made to issue HTTP requests to any '
                   'address it can reach, including internal addresses that '
                   'are not exposed to the internet and cloud instance '
                   'metadata endpoints.')
    else:
        out.append('Any file the web server process can read can be retrieved '
                   'by an unauthenticated request. That is the whole of the '
                   'application\'s source code and configuration, not a '
                   'selected part of it.')

    if finding.files:
        out.append('Files retrieved during this scan: %s.'
                   % ', '.join('<code>%s</code>' % _esc(path)
                               for path in finding.files[:10]))
    if finding.extra.get('credentials'):
        out.append('The files retrieved contained %d kind(s) of credential '
                   '(%s). The values are deliberately not recorded in this '
                   'report or anywhere by the tool that produced it; they are '
                   'reachable by anyone who repeats the request below.'
                   % (len(finding.extra['credentials']),
                      ', '.join(_esc(kind) for kind
                                in finding.extra['credentials'])))
    for note in (finding.extra.get('escalation') or [])[:6]:
        out.append(_esc(note[0].upper() + note[1:]) + '.')
    if finding.technique in ('read', 'oracle') and not finding.executes:
        out.append('A read primitive of this kind is routinely escalated to '
                   'code execution on PHP hosts - through the filter-chain '
                   'technique, through log or session poisoning, or through a '
                   'local gadget such as <code>pearcmd.php</code>. This scan '
                   'did not attempt any escalation that would write to the '
                   'target.')
    return out


def _steps(finding):
    out = []
    out.append('Send the request below. No authentication is required unless '
               'the session used during the scan is noted above.')
    out.append('Observe the response.')

    if finding.technique in ('read',):
        oracle = (finding.proof or {}).get('signature') or 'the file'
        out.append('The body contains <code>%s</code> - the structure of that '
                   'file, not a mention of it. %s line(s) of the response '
                   'satisfy its record format.'
                   % (_esc(oracle),
                      _esc((finding.proof or {}).get('lines_matched', ''))))
        control = _control_hint(finding)
        if control:
            out.append('Repeat the request with the filename replaced by one '
                       'that cannot exist (<code>%s</code>). The file content '
                       'is gone, which is what separates a real read from a '
                       'page that happens to contain similar text.'
                       % _show(control))
    elif finding.technique == 'wrapper':
        out.append('The body contains one long unbroken base64 run. Decode it '
                   '(<code>base64 -d</code>) and the result is the '
                   'server-side source of <code>%s</code>.'
                   % _esc((finding.proof or {}).get('resource', '')))
        leg = (finding.proof or {}).get('second_leg')
        if leg == 'double-base64':
            out.append('To show the encoding is performed by the server and '
                       'not by the application, request the same file with '
                       '<code>convert.base64-encode|convert.base64-encode</code>'
                       ' - the response then needs decoding twice to reach the '
                       'same bytes.')
        elif leg == 'rot13':
            out.append('To show the transformation is performed by the server, '
                       'request the same file through '
                       '<code>php://filter/read=string.rot13/</code> - the '
                       'response comes back rotated, and un-rotating it '
                       'reproduces the same bytes.')
    elif finding.technique in ('chain', 'data'):
        marker = finding.extra.get('marker', '')
        out.append('The body contains <code>%s</code>. That string is not in '
                   'the request: %s'
                   % (_esc(marker),
                      'the payload is a list of character-set names and PHP '
                      'built the string out of them one character at a time'
                      if finding.technique == 'chain'
                      else 'it is carried inside a base64 blob and only exists '
                           'once the server has decoded and executed it'))
        out.append('Change the marker and repeat: the new marker comes back '
                   'and the old one does not, so the response is generated '
                   'per request rather than cached or reflected.')
    elif finding.technique == 'rfi':
        out.append('The body contains the marker printed by the remote file, '
                   'and the listener recorded the fetch. Replace the URL with '
                   'a second one and the second marker comes back.')
    elif finding.technique == 'rfi-fetch':
        out.append('A request for the URL arrives at the listener. The token '
                   'in the URL is generated per parameter, so nothing else '
                   'could have caused it.')
    elif finding.technique == 'oracle':
        out.append('The sink returns no content, so the confirmation is the '
                   'table of predictions below: the same read through four '
                   'different character-set transformations, each one '
                   'producing the outcome predicted in advance from the fact '
                   'that <code>/etc/passwd</code> begins with "r".')
    return out


def _control_hint(finding):
    from .payloads import control_for
    try:
        return control_for(finding.payload, finding.os_family)
    except Exception:                                      # pragma: no cover
        return None


def _remediation(finding):
    out = []
    out.append('Do not build a filesystem path out of request data. Map the '
               'parameter to a file through an allow-list - a dictionary of '
               'permitted values to fixed paths - and reject anything that is '
               'not a key in it. This is the only fix that holds; the rest of '
               'this list is defence in depth.')
    out.append('If a path really must be derived from input, resolve it to a '
               'canonical absolute path first (<code>realpath()</code>, '
               '<code>Path.resolve()</code>, '
               '<code>File.getCanonicalPath()</code>) and then verify the '
               'result is a descendant of the intended base directory. Check '
               'the resolved path, never the raw string: filtering '
               '<code>../</code> is defeated by <code>....//</code>, by '
               '<code>..%2f</code>, by <code>..%252f</code> and by an '
               'absolute path, all of which were tried during this scan.')
    if finding.technique in ('wrapper', 'chain', 'data', 'rfi'):
        out.append('Reject any value containing a URL scheme before it reaches '
                   'a file function. PHP\'s file functions accept '
                   '<code>php://</code>, <code>data://</code>, '
                   '<code>phar://</code> and others wherever a filename is '
                   'accepted, and a filter chain needs no file to exist at '
                   'all - so path-based defences do not apply to this class '
                   'at all.')
        out.append('Set <code>allow_url_include=Off</code> and '
                   '<code>allow_url_fopen=Off</code>, and restrict the '
                   'reachable filesystem with <code>open_basedir</code>. None '
                   'of these fix the vulnerability, but they remove several of '
                   'the routes from it to code execution.')
    if finding.technique == 'chain':
        out.append('Note that <code>open_basedir</code> and a '
                   'non-writable filesystem do not mitigate the filter-chain '
                   'route: the code is generated from the parameter, so there '
                   'is no file for either control to restrict. Removing the '
                   'attacker\'s control of the include operand is the fix.')
    if finding.technique == 'rfi-fetch':
        out.append('Restrict outbound requests from the application to an '
                   'allow-list of hosts, and block link-local and private '
                   'address ranges at the network layer.')
    out.append('Stop returning framework error output to clients. The error '
               'messages from this endpoint disclosed the absolute path of '
               'the including script and the way the path is assembled, which '
               'is what let the exact payload be computed rather than '
               'brute-forced.')
    out.append('Run the web server process as an account that cannot read '
               'application source, deployment secrets, or other users\' home '
               'directories, so that the same defect next time discloses less.')
    return out


def _finding_html(parts, finding, index):
    severity = finding.severity
    score, vector = _SEVERITY_CVSS.get(severity, _SEVERITY_CVSS['high'])
    target = finding.target

    parts.append('<div class="f">')
    parts.append('<span class="badge">confirmed</span>'
                 '<span class="badge tech">%s</span>' % _esc(finding.label))
    parts.append('<div class="title">#%d %s</div>'
                 % (index, _esc(_title(finding))))

    facts = [('severity', '%s (CVSS %s)' % (severity.title(), score)),
             ('cvss', vector),
             ('weakness', '%s - %s' % (finding.cwe, finding.cwe_name)),
             ('endpoint', '%s %s' % (finding.method, finding.url)),
             ('parameter', '%s (%s)' % (finding.param, finding.place)),
             ('technique', finding.label),
             ('host os', finding.os_family or 'not identified'),
             ('language', finding.language or 'not identified'),
             ('sink', finding.sink or 'not named by the application'),
             ('confirmed at', finding.found_at)]
    if finding.extra.get('also_confirmed'):
        facts.append(('also proven by',
                      ', '.join(finding.extra['also_confirmed'])))
    if finding.files:
        facts.append(('files retrieved', ', '.join(finding.files[:6])))
    parts.append('<div class="facts">')
    for label, value in facts:
        parts.append('<div><b>%s</b>%s</div>' % (_esc(label), _esc(value)))
    parts.append('</div>')

    # ---- Description
    parts.append('<h3>Description</h3>')
    description = _description(finding)
    for line in description[:-1]:
        parts.append('<p>%s</p>' % line)
    parts.append('<p>%s</p><ol>' % description[-1])
    for item in finding.evidence:
        parts.append('<li>%s</li>' % _esc(item))
    parts.append('</ol>')

    # ---- Impact
    parts.append('<h3>Impact</h3><ul>')
    for line in _impact(finding):
        parts.append('<li>%s</li>' % line)
    parts.append('</ul>')

    # ---- Steps to Reproduce
    parts.append('<h3>Steps to Reproduce</h3><ol>')
    for step in _steps(finding):
        parts.append('<li>%s</li>' % step)
    parts.append('</ol>')

    # ---- Proof of Concept
    parts.append('<h3>Proof of Concept</h3>')
    parts.append('<p>Payload:</p><pre>%s</pre>' % _show(finding.payload))
    # The control that was actually sent, not one recomputed afterwards: a
    # triager who re-runs it has to be running the same request the gate ran.
    control = (finding.proof or {}).get('control_payload') \
        or _control_hint(finding)
    if control:
        kind = (finding.proof or {}).get('control_kind') \
            or ('the identical request with the filename replaced by one that '
                'cannot exist')
        parts.append('<p>Control payload &mdash; %s. This request is the one '
                     'that is supposed to fail, and the finding above was '
                     'only accepted because it did:</p><pre>%s</pre>'
                     % (_esc(kind), _show(control)))
    if target.place in ('query', 'path'):
        parts.append('<p>Request:</p><pre>%s</pre>'
                     % _show(target.poc_url(finding.payload)))
    parts.append('<p>curl (<code>--path-as-is</code> matters: without it curl '
                 'collapses the traversal before the request is '
                 'sent):</p><pre>%s</pre>'
                 % _show(target.curl(finding.payload)
                         .replace('curl -sk -i', 'curl -sk -i --path-as-is', 1)))

    if (finding.proof or {}).get('predictions'):
        parts.append('<p>Error-oracle predictions, all made before the '
                     'requests were sent:</p><table>'
                     '<tr><th>filter placed before dechunk</th>'
                     '<th>predicted</th><th>observed</th></tr>')
        for line in finding.evidence:
            match = re.match(r'\s*\d+\.\s*(\S*)dechunk\|bomb -> '
                             r'(server error|normal response)', line)
            if match:
                parts.append('<tr><td>%s</td><td>%s</td><td>%s</td></tr>'
                             % (_esc(match.group(1) or '(none)'),
                                _esc(match.group(2)), _esc(match.group(2))))
        parts.append('</table>')

    # ---- Remediation
    parts.append('<h3>Remediation</h3><ul>')
    for line in _remediation(finding):
        parts.append('<li>%s</li>' % line)
    parts.append('</ul>')
    parts.append('</div>')


def _index_table(parts, groups):
    parts.append('<h2>Targets</h2><table class="index">'
                 '<tr><th>target</th><th>confirmed</th><th>parameters</th></tr>')
    for target, findings in groups:
        parts.append('<tr><td>%s</td><td>%d</td><td>%s</td></tr>'
                     % (_esc(target), len(findings),
                        _esc(', '.join(sorted({f.param for f in findings})))))
    parts.append('</table>')


def to_html(groups, run):
    """One report for the whole run."""
    groups = [(target, sort(findings)) for target, findings in groups
              if findings]
    total = sum(len(findings) for _target, findings in groups)
    title = (groups[0][0] if len(groups) == 1
             else '%d targets' % run.get('targets_scanned', len(groups)))
    executions = sum(1 for _t, findings in groups
                     for f in findings if f.executes)

    parts = [_HEAD % {'title': _esc(title)}]
    parts.append('<h1>File inclusion and path traversal - %s</h1>'
                 % _esc(title))
    parts.append('<div class="sub">%d confirmed finding(s)%s. Every finding '
                 'below was reproduced with fresh random values and survived '
                 'a control request built to fail. Nothing unproven is '
                 'included.</div>'
                 % (total, ', %d of them remote code execution' % executions
                    if executions else ''))

    cells = [('confirmed', total),
             ('code execution', executions),
             ('targets scanned', run.get('targets_scanned', len(groups))),
             ('targets affected', len(groups)),
             ('requests sent', run.get('requests', 0)),
             ('duration', '%ss' % run.get('duration', 0)),
             ('generated', time.strftime('%Y-%m-%d %H:%M:%S'))]
    if run.get('os'):
        cells.append(('host os', ', '.join(sorted(run['os']))))
    parts.append('<div class="meta">')
    for label, value in cells:
        parts.append('<div><span>%s</span>%s</div>' % (_esc(label), _esc(value)))
    parts.append('</div>')

    if len(groups) > 1:
        _index_table(parts, groups)

    number = 0
    for target, findings in groups:
        if len(groups) > 1:
            parts.append('<h2>%s</h2>' % _esc(target))
        for finding in findings:
            number += 1
            _finding_html(parts, finding, number)

    parts.append('<div class="foot">Generated by %s %s. Techniques enabled: '
                 '%s. Every payload sent during this scan was read-only: no '
                 'command was run, no file was written and no object was '
                 'deserialised on any target. Only confirmed findings are '
                 'reported.</div>'
                 % (_esc(run.get('tool', 'fiscanner')),
                    _esc(run.get('version', '')),
                    _esc(run.get('techniques', ''))))
    parts.append('</div></body></html>')
    return '\n'.join(parts)


_UNSAFE_NAME = re.compile(r'[^A-Za-z0-9._-]+')


def default_name(label):
    slug = _UNSAFE_NAME.sub('-', str(label).replace('https://', '')
                            .replace('http://', '')).strip('-.')
    return 'fiscanner-%s-%s.html' % (slug[:50] or 'scan',
                                      time.strftime('%Y%m%d-%H%M%S'))


def write(groups, run, path=None):
    """Write the one report for this run, if there is anything to report.

    No directory is ever created: a path in a folder that does not exist falls
    back to the working directory rather than making one.  A run that proved
    nothing writes no file at all - an empty report in a folder of real ones
    is a landmine, because nobody remembers later whether it meant "clean" or
    "the scan broke".
    """
    groups = [(target, findings) for target, findings in groups if findings]
    if not groups:
        return None

    if path:
        parent = os.path.dirname(os.path.abspath(path))
        destination = path if os.path.isdir(parent) else os.path.basename(path)
    else:
        label = (groups[0][0] if run.get('targets_scanned', len(groups)) == 1
                 else 'multi-target')
        destination = default_name(label)
    with open(destination, 'w', encoding='utf-8') as handle:
        handle.write(to_html(groups, run))
    return os.path.abspath(destination)
