"""Scan orchestration: one target in, confirmed file inclusions out.

Phase order

    0  scope, transport, reachability
    1  WAF/CDN fingerprint
    2  crawl                     (pages, forms, scripts)
    3  archives                  (wayback / otx / commoncrawl, optional)
    4  injection points          (query, body, json, path, header, cookie)
    5  hidden parameter mining   (Arjun's binary search, natively and - if
                                  the binary is installed - Arjun itself)
    6  ranking                   (Parth's name table, the published top-25
                                  inclusion parameters, value shape, endpoint)
    7  inclusion techniques      (read, wrapper, chain, data) - threaded
    8  remote inclusion          (optional, needs a reachable listener)
    9  error oracle              (optional, sequential: it depends on response
                                  status and must not race other workers)
   10  report                    (only if something was confirmed)

File inclusion is the only class reported.  Everything the scan learns on the
way - which parameters are hidden, which language answers, which directory
the application prepends - is spent on proving or disproving that a parameter
chooses a file.
"""
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from urllib.parse import urlparse

from .core import external, log, oob, passive, payloads, rank, waf
from .core.config import TOOL, TimeBudgetExceeded, token
from .core.crawler import Crawler
from .core.engine import Engine
from .core.extract import plausible_param
from .core.findings import STRENGTH, dedupe, sort
from .core.http import Requester, add_scheme, normalise, strip_query
from .core.miner import Miner, load_wordlist
from .core.scope import Scope
from .core.targets import (dedupe as dedupe_targets, targets_from_cookies,
                           targets_from_form, targets_from_headers,
                           targets_from_params, targets_from_path,
                           targets_from_url)


class Scanner:
    def __init__(self, settings, scope=None):
        self.s = settings
        self.scope = scope or Scope(
            [settings.target], include_subdomains=settings.include_subdomains,
            extra_hosts=settings.scope_hosts)
        self.req = Requester(settings, self.scope)
        self.bypass = waf.Bypass(settings)
        # The operator's own --read paths have to be in the path lookup table
        # before anything is tested: without them `payloads.path_of` does not
        # recognise the path inside a payload built from it, and every
        # candidate for that file is skipped before a request is sent.
        payloads.register_paths(settings.read_files)
        self.run_token = token(6)
        self.crawl_result = None
        self.passive_urls = set()
        self.passive_params = set()
        self.targets = []
        self.findings = []
        self.waf = None
        self.seed_reply = None
        self.started = time.time()
        self.timed_out = False
        self.unreachable = False
        self.interrupted = False
        self.mined = []
        self.arjun_params = []
        self.collector = None
        self._local = threading.local()
        self._engines = []
        self._announced = {}
        self._printed = False
        self._shared = {'os': settings.os_hint, 'language': None}
        self._lock = threading.Lock()

    # ------------------------------------------------------------- engines --
    def engine(self):
        """One engine per thread; what the OS is, is shared between them."""
        instance = getattr(self._local, 'engine', None)
        if instance is None:
            instance = Engine(self.req, self.s, self.bypass)
            instance.collector = self.collector
            self._local.engine = instance
            with self._lock:
                self._engines.append(instance)
        instance.os_hint = instance.os_hint or self._shared['os']
        instance.language = instance.language or self._shared['language']
        return instance

    def _publish(self, engine):
        with self._lock:
            for field in ('os', 'language'):
                learned = getattr(engine, 'os_hint' if field == 'os'
                                  else 'language', None)
                if learned and not self._shared[field]:
                    self._shared[field] = learned

    def _announce(self, finding):
        """Note a confirmation as it happens - at -v only.

        The screen gets the finding itself later, from `_announce_final`,
        once this target is done and the proofs for one injection point have
        been collapsed into the strongest one.  Printing it here instead is
        what the tool used to do, and it went wrong two ways at once: a
        parameter proven three ways printed three blocks under a summary line
        that said "1 confirmed", and a parameter whose read was later
        upgraded to code execution left "local file read" on screen while the
        report said "remote code execution".

        So: one block per finding, exactly what the report contains, and
        nothing on screen that is not a confirmed finding.
        """
        with self._lock:
            key = finding.key()
            previous = self._announced.get(key)
            if previous is None or (STRENGTH.get(finding.technique, 9)
                                    < STRENGTH.get(previous, 9)):
                self._announced[key] = finding.technique
        log.verbose('confirmed: %s' % finding.line(compact=True)
                    .splitlines()[0])

    def _announce_final(self, findings):
        """The screen output: one block per finding, after deduplication."""
        if self._printed:
            return
        self._printed = True
        for finding in findings:
            log.hit(finding.line(compact=log.level() < log.VERBOSE))

    # -------------------------------------------------------------- phases --
    def phase_reach(self):
        raw = self.s.raw_request
        if raw is not None:
            target = raw.targets(test_headers=False, test_cookies=False)
            probe = target[0].request_args(target[0].value) if target else {
                'url': raw.url, 'method': raw.method,
                'headers': raw.base_headers(), 'cookies': raw.cookies or None}
            reply = self.req.send(**probe)
            if not reply or not reply.ok:
                self.unreachable = True
                return None
            self.s.target = raw.url
            self.seed_reply = reply
            return reply

        url = add_scheme(self.s.target)
        reply = self.req.send(url)
        if (not reply or not reply.ok) and url.startswith('https://'):
            url = 'http://' + url[len('https://'):]
            reply = self.req.send(url)
        if not reply or not reply.ok:
            self.unreachable = True
            return None
        self.s.target = url
        self.seed_reply = reply
        return reply

    def phase_waf(self):
        if self.seed_reply is None:
            return None
        self.waf = waf.fingerprint(self.seed_reply)
        if self.waf:
            log.verbose('waf/cdn: %s' % self.waf)
        return self.waf

    def phase_crawl(self):
        if not self.s.crawl or self.s.passive_only:
            self.crawl_result = _empty_crawl(self.s.target)
            return self.crawl_result
        self.crawl_result = Crawler(self.req, self.scope, self.s).crawl(
            [self.s.target])
        log.verbose('crawl: %s' % self.crawl_result.summary())
        if len(self.crawl_result.urls) <= 1 and not self.crawl_result.forms:
            log.warn('the page answered but contained no links or forms - this '
                     'is usually a WAF challenge or a JavaScript-only front '
                     'page, not an empty site. Anything reported below is '
                     'about that one page, not about the target')
        return self.crawl_result

    def phase_passive(self):
        if not (self.s.passive or self.s.passive_only):
            return
        host = urlparse(self.s.target).hostname or self.s.target
        urls, names = passive.collect(host, self.scope, self.s.external_tools)
        self.passive_urls = set(urls[:self.s.max_urls * 5])
        self.passive_params = set(names)
        self.crawl_result.param_urls |= self.passive_urls

    def phase_targets(self):
        raw = self.s.raw_request
        if raw is not None:
            self.targets = self._filter(dedupe_targets(
                raw.targets(test_headers=self.s.test_headers,
                            test_cookies=self.s.test_cookies), per_handler=0))
            if not self.targets:
                log.warn('no injection points in the request file - it has no '
                         'parameters, no cookies and no testable headers')
            else:
                log.verbose('request file: %s' % raw.describe())
                log.verbose('%d injection point(s) from the request file'
                            % len(self.targets))
            return self.targets

        if self.s.url_only:
            self.targets = self._filter(targets_from_url(self.s.target,
                                                         source='given'))
            if not self.targets:
                log.warn('the URL has no parameters to test - give one with a '
                         'query string, or drop --url-only')
            else:
                log.verbose('url-only: testing %d parameter(s) from the given '
                            'URL: %s' % (len(self.targets),
                                         ', '.join(t.param for t in self.targets)))
            return self.targets

        targets = []
        for url in sorted(self.crawl_result.param_urls):
            targets += targets_from_url(
                url, source='crawl' if url not in self.passive_urls
                else 'wayback')
        for form in self.crawl_result.forms:
            targets += targets_from_form(form)
        if self.s.test_path:
            for url in sorted(self.crawl_result.urls)[:self.s.max_urls]:
                targets += targets_from_path(url)
        if self.s.test_headers and self.seed_reply is not None:
            targets += targets_from_headers(self.s.target)
        if self.s.test_cookies:
            jar = {c.name: c.value for c in self.req.session.cookies}
            jar.update(self.s.cookies or {})
            targets += targets_from_cookies(self.s.target, jar)

        self.targets = self._filter(dedupe_targets(targets))
        log.verbose('injection points found: %d' % len(self.targets))
        return self.targets

    def _filter(self, targets):
        """Apply -p, when the operator named the parameters to test."""
        if not self.s.only_params:
            return targets
        wanted = set(self.s.only_params)
        kept = [t for t in targets
                if t.param.lower() in wanted
                or t.param.lower().lstrip('path:') in wanted
                or t.param.lower().rsplit('.', 1)[-1] in wanted]
        missing = wanted - {t.param.lower() for t in kept}
        if missing:
            log.warn('not found on this target, so not tested: %s'
                     % ', '.join(sorted(missing)))
        return kept

    def phase_mine(self):
        """Names nobody linked: the JavaScript's, the archives', the
        wordlist's."""
        if not self.s.mine:
            return []
        endpoints = self._mining_endpoints()

        if self.s.use_arjun and external.available('arjun'):
            for url in endpoints[:3]:
                names = external.arjun(url, self.s.wordlist)
                for name in names:
                    self.arjun_params.append((url, name))
                    self.targets += targets_from_params(url, [name],
                                                        source='arjun')

        miner = Miner(self.req, self.s)
        wordlist = load_wordlist(self.s.wordlist or self.s.wordlist_size)
        known = self._harvested_names(wordlist)
        found = []
        try:
            for url in endpoints:
                names = list(known)
                if self.s.wordlist or self.s.wordlist_size != 'none':
                    names += [w for w in wordlist if w not in known]
                if not names:
                    continue
                for name, why in miner.mine(url, names):
                    found.append((url, name, why))
        except TimeBudgetExceeded:
            log.verbose('mining stopped: time budget')

        self.mined = found
        for url, name, _why in found:
            self.targets += targets_from_params(url, [name], source='mined')
        self.targets = self._filter(dedupe_targets(self.targets))
        return found

    # How many names harvested from scripts and archives are worth mining.
    HARVEST_CAP = 150

    def _harvested_names(self, wordlist):
        """The names scripts and archives offered, filtered and capped.

        `plausible_param` throws out what cannot be a parameter name at all,
        and the rest is ordered by how much the name itself suggests a file
        path, so that a budget which runs out runs out on `themeColor` rather
        than on `logfile`.
        """
        vocabulary = {word.lower() for word in wordlist}
        already = {t.param for t in self.targets}
        candidates = [name for name
                      in (self.crawl_result.js_params | self.passive_params)
                      if name not in already
                      and plausible_param(name, vocabulary)]
        candidates.sort(key=lambda name: (-rank.name_interest(name), name))
        kept = candidates[:self.HARVEST_CAP]
        if candidates:
            log.verbose('harvested names: %d usable of %d offered by scripts '
                        'and archives, mining the top %d'
                        % (len(candidates),
                           len(self.crawl_result.js_params
                               | self.passive_params),
                           len(kept)))
        return kept

    def phase_parth(self):
        """Let Parth grade the names we have, when the binary is installed."""
        if not (self.s.use_parth and external.available('parth')):
            return {}
        urls = sorted(self.crawl_result.param_urls | self.passive_urls)
        graded = external.parth(urls)
        if not graded:
            return {}
        hot = {name for name, classes in graded.items()
               if any(cls in external.INCLUSION_CLASSES for cls in classes)}
        for target in self.targets:
            if target.param in hot or target.param.rsplit('.', 1)[-1] in hot:
                target.reasons.append('Parth (installed copy): '
                                      'file-inclusion adjacent name')
                target.score += 20
        return graded

    def _mining_endpoints(self):
        """Where mining pays: distinct handlers, parameterised ones first."""
        handlers = []
        seen = set()
        candidates = (sorted(self.crawl_result.param_urls) +
                      sorted(self.crawl_result.api_hints) +
                      sorted(self.crawl_result.urls))
        for url in candidates:
            base = strip_query(url)
            if base in seen:
                continue
            seen.add(base)
            handlers.append(base)
            if len(handlers) >= 5:
                break
        return handlers or [self.s.target]

    def phase_rank(self):
        self.targets = rank.rank(self.targets, self.s.max_params)
        self.phase_parth()
        self.targets.sort(key=lambda t: (-t.score, t.param))
        if self.targets:
            # At -v: while a scan is running the screen carries confirmed
            # findings and nothing else, and how many points are about to be
            # tested is progress, not a finding.  The count is still in the
            # per-target result line and in the summary.
            if not log.queued():
                log.verbose('%d injection point(s)%s - testing'
                            % (len(self.targets),
                               ' behind %s' % self.waf.name
                               if self.waf else ''))
            log.verbose('testing order: %s' % ', '.join(
                '%s(%d)' % (t.param, t.score) for t in self.targets[:5]))
        return self.targets

    def phase_include(self):
        """Read, wrapper, chain and data, in parallel.

        All four are content comparisons against a per-parameter baseline, so
        they are safe to run concurrently: nothing here measures time, and
        every gate compares a response against its own control rather than
        against the target's general behaviour.
        """
        techniques = ''.join(c for c in (self.s.techniques or '').upper()
                             if c in 'FWCD')
        if not techniques or not self.targets:
            return []
        results = []

        def work(target):
            engine = self.engine()
            found = engine.test(target, techniques=techniques)
            self._publish(engine)
            for finding in found:
                self._announce(finding)
            return found

        pool = ThreadPoolExecutor(max_workers=max(1, self.s.threads))
        futures = [pool.submit(work, target) for target in self.targets]
        try:
            for future in futures:
                results += future.result()
            pool.shutdown(wait=True)
        except TimeBudgetExceeded:
            self.timed_out = True
            log.verbose('inclusion phase stopped: time budget')
            self._drain(pool, futures)
        except KeyboardInterrupt:
            self._drain(pool, futures, stop=True)
            raise
        self.findings += results
        return results

    def _drain(self, pool, futures, stop=False):
        """Give up on a running pool without joining it request by request."""
        if stop:
            self.stop()
        for future in futures:
            future.cancel()
        pool.shutdown(wait=False)

    def stop(self):
        """End this target's requests.  Findings already confirmed stand."""
        self.s.stop.set()

    def phase_sequential(self, techniques):
        """Techniques that cannot share the target with other workers.

        The error oracle reads the *response status* as a one-bit answer, and
        a concurrent worker that trips a rate limiter or a WAF at the wrong
        moment writes a 500 into the middle of the measurement.  Remote
        inclusion is sequential for a plainer reason: the listener's answer to
        "was this URL fetched?" is only unambiguous while one URL is in
        flight.
        """
        letters = ''.join(c for c in (self.s.techniques or '').upper()
                          if c in techniques)
        if not letters or not self.targets:
            return []
        proven = {f.key() for f in self.findings}
        pending = [t for t in self.targets if t.key() not in proven]
        if not pending:
            return []
        log.verbose('%s pass: %d parameter(s) with no proof yet'
                    % ('remote inclusion' if letters == 'R' else 'error oracle',
                       len(pending)))
        engine = Engine(self.req, self.s, self.bypass)
        engine.os_hint = self._shared['os']
        engine.language = self._shared['language']
        engine.collector = self.collector
        with self._lock:
            self._engines.append(engine)
        results = []
        try:
            for target in pending[:60]:
                found = engine.test(target, techniques=letters)
                for finding in found:
                    self._announce(finding)
                results += found
        except TimeBudgetExceeded:
            self.timed_out = True
            log.verbose('%s phase stopped: time budget' % letters)
        self._publish(engine)
        self.findings += results
        return results

    def phase_rfi(self):
        """Start the listener, then run the remote-inclusion pass."""
        if not self.s.wants('R'):
            return []
        if not (self.s.rfi_listen or self.s.rfi_url):
            log.verbose('remote inclusion skipped: no listener. Pass '
                        '--rfi-listen (and --rfi-url if the target reaches '
                        'you through a different address)')
            return []
        collector = oob.Collector(self.s.rfi_listen or '0.0.0.0:8000',
                                  self.s.rfi_url)
        try:
            collector.start()
        except OSError as exc:
            log.warn('remote inclusion skipped: the listener could not bind '
                     '(%s)' % exc)
            return []
        self.collector = collector
        try:
            return self.phase_sequential('R')
        finally:
            collector.stop()

    # ----------------------------------------------------------------- run --
    def run(self):
        """Every phase, or as much of one target as the operator allows.

        Ctrl+C ends *this target*, not the run: the caller decides whether the
        next one in the list still gets scanned.  What was already confirmed
        stays confirmed - it was proven by requests that already happened - so
        an interrupted target still returns its findings.
        """
        try:
            if self.phase_reach() is None:
                return self.result()
            self.phase_waf()
            self.phase_crawl()
            self.phase_passive()
            self.phase_targets()
            self.phase_mine()
            self.phase_rank()
            self.phase_include()
            if not self.timed_out:
                self.phase_rfi()
                self.phase_sequential('O')
        except TimeBudgetExceeded as exc:
            self.timed_out = True
            log.verbose('scan stopped at the time budget (%s)' % exc)
        except KeyboardInterrupt:
            self.interrupted = True
            self.stop()
        return self.result()

    def result(self):
        self.findings = sort(dedupe(self.findings))
        self._announce_final(self.findings)
        return self.findings, self.meta()

    def meta(self):
        stats = {}
        for engine in self._engines:
            for key, value in getattr(engine, 'stats', {}).items():
                stats[key] = stats.get(key, 0) + value
        return {
            'tool': TOOL,
            'target': self.s.target,
            'scope': self.scope.describe(),
            'duration': round(time.time() - self.started, 1),
            'requests': self.req.count,
            'urls': len(self.crawl_result.urls) if self.crawl_result else 0,
            'forms': len(self.crawl_result.forms) if self.crawl_result else 0,
            'targets': len(self.targets),
            'mined': len(self.mined),
            'arjun': len(self.arjun_params),
            'archived_urls': len(self.passive_urls),
            'waf': str(self.waf) if self.waf else None,
            'edge_blocks': self.req.edge_blocks,
            'unreadable': (self.crawl_result.unreadable
                           if self.crawl_result else 0),
            'waf_bypass': self.bypass.summary(),
            'os': self._shared['os'],
            'language': self._shared['language'],
            'rfi_listener': (self.collector.summary() if self.collector
                             else None),
            'timed_out': self.timed_out,
            'interrupted': self.interrupted,
            'unreachable': self.unreachable,
            'run_token': self.run_token,
            'techniques': self.s.techniques,
            'errors': self.req.errors,
            'blocked_hosts': sorted(self.scope.blocked),
            'engine_stats': stats,
        }


def _empty_crawl(seed):
    from .core.crawler import CrawlResult
    result = CrawlResult()
    result.urls.add(normalise(seed))
    if urlparse(seed).query:
        result.param_urls.add(normalise(seed))
    return result
