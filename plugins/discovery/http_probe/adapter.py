from __future__ import annotations

import urllib.error
import urllib.request

from pentest.models.events import EventType
from pentest.sdk.context import PluginContext
from pentest.sdk.net import is_private, resolve_host
from pentest.sdk.plugin import Plugin


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """Capture the redirect Location without following it automatically."""

    def __init__(self) -> None:
        self.location: str | None = None

    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: PLR0913
        self.location = newurl
        return None


def _probe(url: str, timeout: float) -> dict:
    no_redirect = _NoRedirect()
    opener = urllib.request.build_opener(no_redirect)
    req = urllib.request.Request(url, method="HEAD")
    result: dict = {"url": url, "status": None, "headers": {}, "redirect": None}
    try:
        with opener.open(req, timeout=timeout) as resp:
            result["status"] = resp.status
            result["headers"] = {k.lower(): v for k, v in resp.headers.items()}
    except urllib.error.HTTPError as exc:
        result["status"] = exc.code
        result["headers"] = {k.lower(): v for k, v in exc.headers.items()}
    except (urllib.error.URLError, TimeoutError, OSError):
        return result
    result["redirect"] = no_redirect.location
    return result


class HttpProbe(Plugin):
    id = "discovery.http-probe"
    capabilities = ["http.probe"]

    def execute(self, ctx: PluginContext) -> dict:
        host = ctx.inputs.get("host") or ctx.target
        base = ctx.inputs.get("base", "https")
        url = f"{base}://{host}/"

        # SSRF guard: never let a probe touch private/link-local/metadata space.
        for ip in resolve_host(host):
            if is_private(ip):
                raise PermissionError(f"refusing to probe private address '{ip}' for '{host}'")

        max_redirects = ctx.limits.max_redirects if ctx.limits else 5
        redirect_chain = []
        current = url
        result: dict = {}
        for _hop in range(max_redirects + 1):
            ctx.check_cancelled()
            result = _probe(current, 10)
            location = result.get("redirect")
            if not location:
                break
            validated = ctx.validate_redirect(location)
            redirect_chain.append(validated)
            current = location
        else:
            raise RuntimeError(f"too many redirects for '{host}'")

        result["host"] = host
        result["redirect_chain"] = redirect_chain

        headers = result.get("headers") or {}
        ctx.record_evidence(
            "service",
            {"host": host, "port": 443 if base == "https" else 80, "protocol": base,
             "status": result.get("status")},
        )
        if headers.get("server"):
            ctx.emit(EventType.TECHNOLOGY_DETECTED, {"host": host, "technology": headers["server"]})
        ctx.emit(EventType.SERVICE_DETECTED, {"host": host, "service": base, "status": result.get("status")})
        return result
