"""Scope guard.

Every outbound request passes through here.  The scanner refuses to touch a
host the operator did not put in scope; this is what keeps a crawl - and a
payload - from wandering off the authorised target.
"""
from urllib.parse import urlparse

# Common multi-label public suffixes, enough to derive a registrable domain
# without shipping the whole Public Suffix List.
_MULTI_SUFFIX = {
    'co.uk', 'org.uk', 'me.uk', 'ac.uk', 'gov.uk', 'net.uk', 'sch.uk',
    'com.tr', 'net.tr', 'org.tr', 'gov.tr', 'edu.tr', 'k12.tr', 'bel.tr', 'av.tr',
    'com.au', 'net.au', 'org.au', 'edu.au', 'gov.au',
    'com.br', 'net.br', 'org.br', 'gov.br',
    'co.jp', 'ne.jp', 'or.jp', 'ac.jp', 'go.jp',
    'com.cn', 'net.cn', 'org.cn', 'gov.cn', 'edu.cn',
    'co.in', 'net.in', 'org.in', 'gov.in', 'ac.in',
    'com.mx', 'com.ar', 'com.co', 'com.sg', 'com.hk', 'com.tw', 'com.my',
    'co.za', 'co.nz', 'co.kr', 'co.il', 'co.id', 'co.th',
    'github.io', 'herokuapp.com', 'vercel.app', 'netlify.app', 'pages.dev',
    'azurewebsites.net', 'cloudfront.net', 'appspot.com',
}


def hostname(url):
    try:
        return (urlparse(url).hostname or '').lower().strip('.')
    except ValueError:
        return ''


def registrable(host):
    """Best-effort eTLD+1 for a hostname."""
    host = (host or '').lower().strip('.')
    parts = host.split('.')
    if len(parts) <= 2:
        return host
    if '.'.join(parts[-2:]) in _MULTI_SUFFIX:
        return '.'.join(parts[-3:])
    return '.'.join(parts[-2:])


class Scope:
    """Holds the authorised hosts and answers in/out-of-scope questions."""

    def __init__(self, seeds, include_subdomains=False, extra_hosts=None):
        if isinstance(seeds, str):
            seeds = [seeds]
        self.include_subdomains = include_subdomains
        self.hosts = set()
        self.domains = set()
        for seed in list(seeds) + list(extra_hosts or []):
            host = hostname(seed) or seed.lower().strip('.')
            if not host:
                continue
            self.hosts.add(host)
            self.domains.add(registrable(host))
        self.blocked = set()

    def allows_host(self, host):
        host = (host or '').lower().strip('.')
        if not host:
            return False
        if host in self.hosts:
            return True
        if not self.include_subdomains:
            return False
        return registrable(host) in self.domains

    def allows(self, url):
        parsed = urlparse(url)
        if parsed.scheme not in ('http', 'https', ''):
            return False
        return self.allows_host(parsed.hostname or '')

    def reject(self, url):
        """Record and report an out-of-scope URL."""
        host = hostname(url)
        if host:
            self.blocked.add(host)
        return False

    def describe(self):
        mode = 'domain + subdomains' if self.include_subdomains else 'exact hosts'
        return '%s (%s)' % (', '.join(sorted(self.hosts)) or 'none', mode)
