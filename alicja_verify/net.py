"""Tiny HTTP helper (stdlib urllib). Polite: custom User-Agent, timeouts, size cap, delay."""
import time
import urllib.error
import urllib.request

from . import __version__

# Outside the journal endpoints (/ots/*, /api/ots) the site rejects generic script user agents
# (python-urllib, curl, ...) with 403 and may block the IP, so the verifier always identifies itself explicitly.
USER_AGENT = "alicja-verify/%s (+https://github.com/AlicjaLab/alicja-verify)" % __version__
MAX_BYTES = 4 << 20


class NetError(RuntimeError):
    pass


class _Redirects(urllib.request.HTTPRedirectHandler):
    """Follow redirects only to https (or http when explicitly allowed for local tests)."""

    def __init__(self, allow_http):
        self.allow_http = allow_http

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        if not (newurl.startswith("https://") or (self.allow_http and newurl.startswith("http://"))):
            raise NetError("refusing redirect to non-https url: %s" % newurl[:200])
        return super().redirect_request(req, fp, code, msg, headers, newurl)


class Http:
    def __init__(self, timeout=20.0, delay=0.0, allow_http=False, user_agent=USER_AGENT):
        self.timeout = timeout
        self.delay = delay
        self.allow_http = allow_http
        self.ua = user_agent
        self._last = 0.0
        self._opener = urllib.request.build_opener(_Redirects(allow_http))

    def get(self, url, accept="*/*"):
        """Return (status, body bytes). 404 and other HTTP errors are returned, not raised.
        HTTP 429 (rate limit) is retried up to 3 times with a growing pause."""
        for attempt in range(4):
            st, body = self._get(url, accept)
            if st != 429 or attempt == 3:
                return st, body
            time.sleep(20 * (attempt + 1))
        return st, body

    def _get(self, url, accept):
        if not (url.startswith("https://") or (self.allow_http and url.startswith("http://"))):
            raise NetError("refusing non-https url: %s" % url)
        wait = self._last + self.delay - time.monotonic()
        if wait > 0:
            time.sleep(wait)
        req = urllib.request.Request(url, headers={"User-Agent": self.ua, "Accept": accept})
        try:
            with self._opener.open(req, timeout=self.timeout) as r:
                body = r.read(MAX_BYTES + 1)
                status = r.status
        except urllib.error.HTTPError as e:
            status, body = e.code, b""
        except (urllib.error.URLError, OSError) as e:
            raise NetError("%s: %s" % (url, e))
        finally:
            self._last = time.monotonic()
        if len(body) > MAX_BYTES:
            raise NetError("response too large: %s" % url)
        return status, body
