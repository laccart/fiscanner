#!/usr/bin/env python3
"""fiscanner - parameter discovery to proven file inclusion, in one command.

    python fiscanner.py -u https://target.com
    python fiscanner.py -l targets.txt
    cat targets.txt | python fiscanner.py

Targets are queued and scanned in order, one at a time.

While a scan is running the screen carries **confirmed findings and nothing
else**.  Progress, ranking, and which proof superseded which all live behind
-v, because on screen they read like findings and they are not.  What remains
at the default level is the one-line result per target - which is what stops
a scan that tested nothing from looking clean - and the path of the report.
`-q` drops those two as well, so the output is findings alone.

Only confirmed findings are written to a report, and a scan that proves
nothing writes no file at all.
"""
import argparse
import os
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from fiscanner.core import log                              # noqa: E402
from fiscanner.core.colors import CYAN, END, GREY, YELLOW    # noqa: E402
from fiscanner.core.config import (Settings, TECHNIQUE_LETTERS, TOOL,
                                   VERSION)                  # noqa: E402
from fiscanner.core.http import add_scheme                   # noqa: E402
from fiscanner.core.rawrequest import RawRequest             # noqa: E402
from fiscanner.core import reporter                          # noqa: E402
from fiscanner.scanner import Scanner                        # noqa: E402

BANNER = r"""
   __ _
  / _(_)___ ___ __ _ _ __  _ __   ___ _ __
 | |_| / __|/ __/ _` | '_ \| '_ \ / _ \ '__|  file inclusion, proven
 |  _| \__ \ (_| (_| | | | | | | |  __/ |     parameters in, files out
 |_| |_|___/\___\__,_|_| |_|_| |_|\___|_|     v%s
""" % VERSION


def parse_args(argv=None):
    parser = argparse.ArgumentParser(
        prog='fiscanner',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        description='Find every parameter a target exposes, rank the ones that '
                    'look like they become a filename, then prove which of '
                    'them read files or execute code.',
        epilog="""examples
  python fiscanner.py -u https://target.com
  python fiscanner.py -u "https://target.com/index.php?page=home" --url-only
  python fiscanner.py -u https://target.com --technique FWCD --deep
  python fiscanner.py -u https://target.com --os windows
  python fiscanner.py -u https://target.com --read /var/www/.env
  python fiscanner.py -u https://target.com --rfi-listen 0.0.0.0:8000 \\
                       --rfi-url http://1.2.3.4:8000 --technique FWCDR
  python fiscanner.py -l scope.txt --include-subdomains --target-timeout 900
  python fiscanner.py -r request.txt
  cat live-hosts.txt | python fiscanner.py -q
""")

    source = parser.add_argument_group('target')
    source.add_argument('-u', '--url', help='a single target (domain or URL)')
    source.add_argument('-l', '--list', dest='list_file',
                        help='file with one target per line; targets are '
                             'queued and scanned in order')
    source.add_argument('-r', '--request', dest='request_file', metavar='FILE',
                        help='a raw HTTP request saved from Burp (or any '
                             'proxy). The scan tests that request only: body, '
                             'query, cookies and headers. Mark points with * '
                             'to pin them')
    source.add_argument('--scheme', default='https', choices=['https', 'http'],
                        help='scheme for -r, which does not carry one '
                             '(default https)')
    source.add_argument('--include-subdomains', action='store_true',
                        help='allow subdomains of the target in scope')
    source.add_argument('--scope-host', action='append', default=[],
                        dest='scope_hosts', metavar='HOST',
                        help='extra in-scope host (repeatable)')

    discovery = parser.add_argument_group('discovery')
    discovery.add_argument('--no-crawl', action='store_true',
                           help='test only the URL given, do not crawl')
    discovery.add_argument('-d', '--depth', type=int, default=2,
                           help='crawl depth (default 2)')
    discovery.add_argument('--max-urls', type=int, default=200,
                           help='crawl budget in URLs (default 200)')
    discovery.add_argument('--passive', action='store_true',
                           help='also pull URLs from wayback / otx / commoncrawl')
    discovery.add_argument('--passive-only', action='store_true',
                           help='skip the crawl, use archives only')
    discovery.add_argument('--external-tools', action='store_true',
                           help='also use gau / waybackurls / katana if installed')
    discovery.add_argument('--no-mine', action='store_true',
                           help='skip hidden parameter mining')
    discovery.add_argument('--use-arjun', action='store_true',
                           help='also run Arjun on the main endpoints, if it '
                                'is installed, and merge what it finds')
    discovery.add_argument('--use-parth', action='store_true',
                           help='also run Parth over the discovered URLs, if '
                                'it is installed, and let it raise the rank '
                                'of file-inclusion adjacent names')
    discovery.add_argument('-w', '--wordlist', help='parameter wordlist file')
    discovery.add_argument('--wordlist-size', default='small',
                           choices=['none', 'small', 'medium', 'large'],
                           help='built-in wordlist to mine with (default small)')
    discovery.add_argument('--chunk-size', type=int, default=128,
                           help='parameters per mining request (default 128)')
    discovery.add_argument('--headers', action='store_true',
                           help='also test request headers as injection points')
    discovery.add_argument('--test-cookies', action='store_true',
                           help='also test cookies as injection points')
    discovery.add_argument('--no-path', action='store_true',
                           help='do not test path segments')
    discovery.add_argument('--url-only', action='store_true',
                           help='test only the parameters written in the given '
                                'URL - no crawl, no mining, no path/header/'
                                'cookie points')
    discovery.add_argument('-p', '--param', action='append', default=[],
                           metavar='NAME',
                           help='test only these parameter names, comma '
                                'separated or repeated')

    testing = parser.add_argument_group('testing')
    testing.add_argument('--technique', default='FWCD', metavar='FWCDRO',
                         help='F=file read (traversal) W=php://filter source '
                              'disclosure C=php filter chain code execution '
                              'D=data:// code execution R=remote file '
                              'inclusion O=blind read via error oracle '
                              '(default FWCD; R needs --rfi-listen)')
    testing.add_argument('--os', dest='os_hint',
                         choices=['unix', 'windows'],
                         help='restrict probe files to one family instead of '
                              'trying both')
    testing.add_argument('--deep', action='store_true',
                         help='walk the full traversal matrix - every '
                              'separator spelling, every encoding, every '
                              'suffix defeat - instead of stopping when the '
                              'fast set finds nothing. Slow, and the right '
                              'setting for a parameter you are sure about')
    testing.add_argument('--read', action='append', default=[],
                         dest='read_files', metavar='PATH',
                         help='also try to read this absolute path (repeatable)')
    testing.add_argument('--max-params', type=int, default=0,
                         help='test only the N highest ranked parameters')
    testing.add_argument('--no-impact', action='store_true',
                         help='do not read further files after a finding is '
                              'confirmed. The report then says what was '
                              'proven and nothing about how far it reaches')
    testing.add_argument('--no-waf-bypass', action='store_true',
                         help='do not retry blocked payloads in obfuscated form')
    testing.add_argument('--aggressive', action='store_true',
                         help='permit the escalation routes that write to the '
                              'target: log poisoning and the pearcmd gadget. '
                              'Off by default because neither is needed to '
                              'prove the bug and both leave something behind')

    rfi = parser.add_argument_group('remote file inclusion')
    rfi.add_argument('--rfi-listen', nargs='?', const='0.0.0.0:8000',
                     metavar='HOST:PORT',
                     help='bind a listener that serves a marker file and '
                          'records fetches (default 0.0.0.0:8000). Enables '
                          'technique R')
    rfi.add_argument('--rfi-url', metavar='URL',
                     help='the address the target should be told to fetch, '
                          'when it differs from the bind address (behind NAT '
                          'it always does), e.g. http://1.2.3.4:8000')

    transport = parser.add_argument_group('transport')
    transport.add_argument('-t', '--threads', type=int, default=8,
                           help='workers for the inclusion phase (default 8)')
    transport.add_argument('--rate', type=float, default=12,
                           help='requests per second cap (default 12)')
    transport.add_argument('--timeout', type=int, default=15,
                           help='request timeout in seconds (default 15)')
    transport.add_argument('--retries', type=int, default=2)
    transport.add_argument('--delay', type=float, default=0.0,
                           help='extra delay between requests')
    transport.add_argument('--proxy', help='http://127.0.0.1:8080')
    transport.add_argument('-H', '--header', action='append', default=[],
                           metavar='"Name: value"',
                           help='extra header (repeatable)')
    transport.add_argument('-b', '--cookie', help='cookie header value')
    transport.add_argument('--random-agent', action='store_true')

    budget = parser.add_argument_group('budget')
    budget.add_argument('--target-timeout', type=int, default=0,
                        help='seconds per target, 0 = no limit')
    budget.add_argument('--max-requests', type=int, default=0,
                        help='request cap per target, 0 = no limit')

    output = parser.add_argument_group('output')
    output.add_argument('-o', '--output',
                        help='report file path (one HTML report per run, '
                             'written to the working directory by default)')
    output.add_argument('-v', '--verbose', action='count', default=0,
                        help='-v adds the scan detail the default hides: what '
                             'was tested, what the gate rejected and why, and '
                             'which proofs upgraded. -vv adds debug')
    output.add_argument('-q', '--quiet', action='store_true',
                        help='print confirmed findings and nothing else - no '
                             'per-target line, no report path, no warnings. '
                             'Findings still appear live, as each one is '
                             'confirmed')
    output.add_argument('--no-banner', action='store_true')
    output.add_argument('--version', action='version',
                        version='%s %s' % (TOOL, VERSION))

    return parser.parse_args(argv)


def check_techniques(args):
    """Refuse a technique string that would run nothing.

    Reported as an error rather than ignored, because the alternative is the
    worst output this tool can produce: a typo in `--technique` makes every
    target come back "clean", which is a claim about tests that ran, and none
    did.
    """
    wanted = (args.technique or '').upper()
    if not wanted:
        return 'no techniques selected - --technique cannot be empty'
    unknown = sorted({letter for letter in wanted
                      if letter not in TECHNIQUE_LETTERS})
    if unknown:
        return ('unknown technique letter(s) %s - valid letters are %s (%s)'
                % (', '.join(unknown), ''.join(sorted(TECHNIQUE_LETTERS)),
                   ', '.join('%s=%s' % (letter, name) for letter, name
                             in sorted(TECHNIQUE_LETTERS.items()))))
    return None


def read_request(args):
    """Load the saved request, or None.  The file is the operator's - this
    only reads it."""
    if not args.request_file:
        return None
    try:
        raw = RawRequest.load(args.request_file, args.scheme)
    except (OSError, ValueError) as exc:
        print('cannot read %s: %s' % (args.request_file, exc))
        return False
    return raw


def read_targets(args):
    targets = []
    if args.url:
        targets.append(args.url.strip())
    if args.list_file:
        with open(args.list_file, encoding='utf-8', errors='ignore') as handle:
            targets += [line.strip() for line in handle if line.strip()
                        and not line.startswith('#')]
    if not sys.stdin.isatty() and not targets:
        targets += [line.strip() for line in sys.stdin if line.strip()
                    and not line.startswith('#')]
    seen, unique = set(), []
    for target in targets:
        target = add_scheme(target)
        if target in seen:
            continue
        seen.add(target)
        unique.append(target)
    return unique


def build_settings(args, target, raw_request=None):
    headers = {}
    for item in args.header:
        if ':' in item:
            name, value = item.split(':', 1)
            headers[name.strip()] = value.strip()
    cookies = {}
    if args.cookie:
        for pair in args.cookie.split(';'):
            if '=' in pair:
                name, value = pair.split('=', 1)
                cookies[name.strip()] = value.strip()

    only_params = []
    for item in args.param:
        only_params += [piece for piece in item.split(',') if piece.strip()]

    techniques = args.technique.upper()
    if (args.rfi_listen or args.rfi_url) and 'R' not in techniques:
        # Asking for the listener and then not running the phase because the
        # default letters do not include R is a trap.
        techniques += 'R'

    return Settings(
        target,
        timeout=args.timeout, rate=args.rate, threads=args.threads,
        retries=args.retries, proxy=args.proxy, headers=headers,
        cookies=cookies, random_agent=args.random_agent, delay=args.delay,
        include_subdomains=args.include_subdomains,
        scope_hosts=args.scope_hosts,
        level=args.depth, max_urls=args.max_urls, crawl=not args.no_crawl,
        passive=args.passive or args.passive_only,
        passive_only=args.passive_only,
        external_tools=args.external_tools, mine=not args.no_mine,
        use_arjun=args.use_arjun, use_parth=args.use_parth,
        wordlist=args.wordlist, wordlist_size=args.wordlist_size,
        chunk_size=args.chunk_size, test_headers=args.headers,
        test_cookies=args.test_cookies, test_path=not args.no_path,
        url_only=args.url_only, only_params=only_params,
        raw_request=raw_request,
        techniques=techniques, os_hint=args.os_hint, deep=args.deep,
        read_files=args.read_files, max_params=args.max_params,
        impact=not args.no_impact,
        skip_waf_bypass=args.no_waf_bypass, aggressive=args.aggressive,
        rfi_listen=args.rfi_listen, rfi_url=args.rfi_url,
        target_timeout=args.target_timeout, max_requests=args.max_requests,
        output=args.output, quiet=args.quiet)


def scan_one(args, target, many, raw_request=None):
    settings = build_settings(args, target, raw_request)
    if many:
        log.set_prefix(target.replace('https://', '').replace('http://', ''))
    scanner = Scanner(settings)
    error = None
    try:
        findings, meta = scanner.run()
    except KeyboardInterrupt:
        scanner.stop()
        scanner.interrupted = True
        findings, meta = scanner.result()
    except Exception as exc:                     # one dead target must not end
        findings, meta = [], scanner.meta()      # a thousand-host queue
        error = '%s: %s' % (type(exc).__name__, exc)
        log.debug('scan failed: %r' % exc)

    if args.verbose and not args.quiet:
        print(reporter.console(findings, meta))
    elif not args.quiet:
        # -q already printed every finding live, as it was confirmed, and
        # prints nothing else at all: no per-target line, no report path.
        # That is what makes `-q > findings.txt` a file of findings.
        line = reporter.brief(findings, meta, error=error)
        if line:
            print(line)
    return {'target': target, 'findings': findings, 'meta': meta,
            'confirmed': len(findings), 'requests': meta.get('requests', 0),
            'error': error, 'interrupted': meta.get('interrupted', False)}


def main(argv=None):
    args = parse_args(argv)
    log.set_level(0 if args.quiet else min(3, 1 + args.verbose))

    complaint = check_techniques(args)
    if complaint:
        print(complaint)
        return 2

    raw_request = read_request(args)
    if raw_request is False:
        return 2
    if raw_request is not None:
        targets = [raw_request.url]
    else:
        targets = read_targets(args)
    if not targets:
        print('no target given.  use -u, -l or pipe a list on stdin '
              '(--help for everything else)')
        return 2

    if not args.no_banner and not args.quiet:
        print('%s%s%s' % (CYAN, BANNER, END))

    if args.aggressive and not args.quiet:
        print('%saggressive mode: the escalation routes that write to the '
              'target - access-log poisoning and the pearcmd gadget - are '
              'unlocked. Both leave something behind on the host. Only use '
              'this where you are authorised to.%s' % (YELLOW, END))

    rows = []
    started = time.time()
    stopped_early = False
    last_interrupt = 0.0
    for index, target in enumerate(targets):
        try:
            rows.append(scan_one(args, target, many=len(targets) > 1,
                                 raw_request=raw_request))
        except KeyboardInterrupt:
            rows.append({'target': target, 'findings': [], 'meta': {},
                         'confirmed': 0, 'requests': 0, 'error': None,
                         'interrupted': True})
        log.set_prefix('')
        if not rows[-1].get('interrupted'):
            continue

        # Ctrl+C ends the target, not the queue.  A second one within two
        # seconds - the deliberate double tap - ends the run.
        now = time.time()
        double = (now - last_interrupt) < 2.0
        last_interrupt = now
        remaining = len(targets) - index - 1
        if double or not remaining:
            stopped_early = bool(remaining)
            if remaining and not args.quiet:
                print('%sstopping - %d target(s) not scanned%s'
                      % (YELLOW, remaining, END))
            break
        if not args.quiet:
            print('%sskipped - moving to the next target (Ctrl+C again within '
                  'two seconds to stop the run)%s' % (GREY, END))

    if stopped_early and not args.quiet:
        print('%s%d of %d target(s) scanned%s'
              % (GREY, len(rows), len(targets), END))

    log.set_prefix('')
    if len(targets) > 1 and not args.quiet:
        print(reporter.queue_summary(rows, verbose=bool(args.verbose)))

    # One run, one report - whether that run was a single host or a thousand.
    families = {row['meta'].get('os') for row in rows if row['meta'].get('os')}
    run = {'tool': TOOL, 'version': VERSION,
           'targets_scanned': len(rows),
           'requests': sum(row['requests'] for row in rows),
           'duration': round(time.time() - started, 1),
           'techniques': args.technique,
           'os': sorted(families)}
    path = reporter.write([(row['target'], row['findings']) for row in rows],
                          run, path=args.output)
    if args.quiet:
        pass                      # findings and nothing else
    elif path:
        print('%sreport: %s%s' % (CYAN, path, END))
    else:
        print('%sno report written - nothing was confirmed%s' % (GREY, END))
    return 1 if any(row['confirmed'] for row in rows) else 0


if __name__ == '__main__':
    sys.exit(main())
