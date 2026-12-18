"""Crawling, bounded by scope, depth, URL budget and the time budget.

The crawl is not the point of this tool - it exists to find the requests worth
injecting into.  So it prefers pages that carry parameters, follows the
JavaScript that builds requests, and stops early rather than mapping a site.
"""
from concurrent.futures import ThreadPoolExecutor
from urllib.parse import urlparse

from . import log
from .config import TimeBudgetExceeded
from .extract import (forms as extract_forms, html_params, inline_scripts,
                      js_endpoints, js_params, links, script_urls)
from .http import content_type, is_static, normalise, strip_query


class CrawlResult:
    def __init__(self):
        self.urls = set()             # every in-scope URL seen
        self.param_urls = set()       # URLs that carry a query string
        self.forms = []
        self.js_urls = set()
        self.js_params = set()        # names seen in scripts/markup, no URL yet
        self.pages = {}               # url -> body, for the pages actually fetched
        self.api_hints = set()        # endpoints a bundle references
        self.unreadable = 0           # pages the edge answered instead of the app

    def summary(self):
        return ('%d url(s), %d with parameters, %d form(s), %d script(s), '
                '%d name(s) from markup/js'
                % (len(self.urls), len(self.param_urls), len(self.forms),
                   len(self.js_urls), len(self.js_params)))


class Crawler:
    def __init__(self, requester, scope, settings):
        self.req = requester
        self.scope = scope
        self.s = settings

    def crawl(self, seeds):
        """Breadth-first, a wave at a time.

        The wave is fetched in parallel and then parsed in queue order, so the
        crawl keeps its shape - parameterised pages first, depth respected,
        the URL budget exact - while the waiting happens once instead of once
        per page.  The rate limiter is global, so this does not hit the target
        any harder than the sequential version did; it only stops the scan
        from spending its whole crawl budget on round-trip latency.
        """
        result = CrawlResult()
        queue = [(normalise(url), 0) for url in seeds]
        seen = set()
        width = max(1, min(8, getattr(self.s, 'threads', 8)))
        pool = ThreadPoolExecutor(max_workers=width)

        try:
            while queue:
                wave = []
                while queue and len(wave) < width:
                    url, depth = queue.pop(0)
                    if url in seen or len(seen) >= self.s.max_urls:
                        continue
                    if not self.scope.allows(url) or is_static(url):
                        continue
                    seen.add(url)
                    wave.append((url, depth))
                if not wave:
                    continue

                replies = list(pool.map(lambda item: self.req.send(item[0]), wave))

                for (url, depth), reply in zip(wave, replies):
                    self._page(result, queue, seen, url, depth, reply)
        except TimeBudgetExceeded:
            log.verbose('crawl stopped: time budget')
        finally:
            pool.shutdown(wait=False)

        self._read_scripts(result)
        return result

    def _page(self, result, queue, seen, url, depth, reply):
        """Everything one fetched page contributes to the crawl."""
        if not reply or not reply.ok:
            result.unreadable += 1
            return
        if getattr(reply, 'blocked', False):
            # The edge answered, so this page's links, forms and scripts are
            # not missing - they were never shown to us.  Counted, because a
            # crawl that saw nothing must not be reported as a site with
            # nothing on it.
            result.unreadable += 1
            return
        # A page that does not exist is still worth parsing - its nav is the
        # site's nav - but it is not worth *testing*.  A query-less 404 is a
        # dead path, and adding it here turns into a path-segment target that
        # spends three calibration requests proving a URL is gone.  A
        # parameterised 404 is kept: plenty of live handlers answer 404 to a
        # value they do not recognise, which is the whole point of `?page=`.
        dead = reply.status in (404, 410) and not urlparse(url).query
        if not dead:
            result.urls.add(url)
            if urlparse(url).query:
                result.param_urls.add(url)

        mime = content_type(reply)
        if 'json' in mime:
            return
        if not ('html' in mime or 'xml' in mime or mime == ''):
            return

        body = reply.text
        result.pages[url] = body
        result.js_params |= html_params(body)

        for form in extract_forms(body, reply.url or url):
            if self.scope.allows(form['action']):
                result.forms.append(form)

        for script in script_urls(body, reply.url or url):
            if self.scope.allows(script):
                result.js_urls.add(script)
        for chunk in inline_scripts(body):
            result.js_params |= js_params(chunk)
            result.api_hints |= {u for u in js_endpoints(chunk, url)
                                 if self.scope.allows(u)}

        if depth >= self.s.level:
            return
        for link in links(body, reply.url or url):
            candidate = normalise(link)
            if candidate in seen or not self.scope.allows(candidate):
                continue
            if is_static(candidate):
                continue
            result.urls.add(candidate)
            if urlparse(candidate).query:
                result.param_urls.add(candidate)
            queue.append((candidate, depth + 1))
        # Parameterised URLs first: they are the reason we are here.
        queue.sort(key=lambda item: (0 if urlparse(item[0]).query else 1, item[1]))

    def _read_scripts(self, result):
        """Fetch the bundles and mine them for names and endpoints."""
        budget = min(len(result.js_urls), 25)
        if not budget:
            return
        urls = sorted(result.js_urls)[:budget]
        width = max(1, min(8, getattr(self.s, 'threads', 8)))
        pool = ThreadPoolExecutor(max_workers=width)
        try:
            for url, reply in zip(urls, pool.map(self.req.send, urls)):
                if not reply or not reply.ok:
                    continue
                result.js_params |= js_params(reply.text)
                for endpoint in js_endpoints(reply.text, url):
                    if self.scope.allows(endpoint) and not is_static(endpoint):
                        result.api_hints.add(normalise(endpoint))
        except TimeBudgetExceeded:
            log.verbose('script analysis stopped: time budget')
        finally:
            pool.shutdown(wait=False)
        log.verbose('scripts: %d name(s), %d endpoint hint(s)'
                    % (len(result.js_params), len(result.api_hints)))


def endpoints_of(result):
    """Distinct request handlers found, query strings removed."""
    return {strip_query(url) for url in result.urls}
