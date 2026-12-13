"""Zero-dependency HTTP client for the Athena Omega multi-protocol gateway."""

from __future__ import annotations

import base64
import http.client
import json
import urllib.error
import urllib.parse
import urllib.request
from typing import Any, Literal

from .auth import sign_hmac_bearer_token, sign_tenant_header, validate_tenant_id
from .errors import AthenaAuthError, AthenaError, AthenaHttpError

AuthMode = Literal["hmac_bearer", "tenant_header", "bearer"]


def _reject_header_injection(name: str, value: str) -> str:
    if any(ch in value for ch in ("\r", "\n", "\x00")):
        raise ValueError(f"header `{name}` contains forbidden control characters")
    return value


class AthenaClient:
    """Thin zero-dependency Python client for Athena Omega `/v2/*` and discovery APIs."""

    def __init__(
        self,
        base_url: str = "http://127.0.0.1:8787",
        *,
        bearer_token: str | None = None,
        hmac_secret: str | bytes | None = None,
        tenant_id: str = "default",
        auth_mode: AuthMode | None = None,
        timeout: float = 30.0,
        default_headers: dict[str, str] | None = None,
    ) -> None:
        parsed = urllib.parse.urlparse(base_url)
        if parsed.scheme not in ("http", "https") or not parsed.netloc:
            raise ValueError(f"base_url must be a valid http(s) URL, got {base_url!r}")
        if timeout <= 0:
            raise ValueError("timeout must be > 0")

        self.base_url = base_url.rstrip("/")
        self.timeout = float(timeout)
        self._bearer_token = (
            _reject_header_injection("Authorization", bearer_token)
            if bearer_token is not None
            else None
        )
        self._hmac_secret = hmac_secret
        self._tenant_id = validate_tenant_id(tenant_id)
        if auth_mode is not None:
            if auth_mode not in ("hmac_bearer", "tenant_header", "bearer"):
                raise ValueError(f"unsupported auth_mode: {auth_mode!r}")
            self._auth_mode: AuthMode | None = auth_mode
        elif bearer_token is not None:
            self._auth_mode = "bearer"
        elif hmac_secret is not None:
            self._auth_mode = "hmac_bearer"
        else:
            self._auth_mode = None

        self._default_headers: dict[str, str] = {}
        if default_headers:
            for k, v in default_headers.items():
                self._default_headers[_reject_header_injection("name", k)] = (
                    _reject_header_injection(k, v)
                )

    def __enter__(self) -> AthenaClient:
        return self

    def __exit__(self, *_exc: object) -> None:
        return None

    @staticmethod
    def _set_header_ci(headers: dict[str, str], name: str, value: str) -> None:
        target = name.lower()
        for existing in [k for k in headers if k.lower() == target]:
            del headers[existing]
        headers[name] = value

    def _build_headers(self, *, accept: str = "application/json", has_body: bool = False) -> dict[str, str]:
        headers: dict[str, str] = {
            "Accept": accept,
            "User-Agent": "athena-py/0.1.0",
        }
        if has_body:
            headers["Content-Type"] = "application/json"
        for k, v in self._default_headers.items():
            self._set_header_ci(headers, k, v)

        if self._auth_mode == "bearer":
            if not self._bearer_token:
                raise ValueError("auth_mode='bearer' requires bearer_token")
            self._set_header_ci(headers, "Authorization", f"Bearer {self._bearer_token}")
        elif self._auth_mode == "hmac_bearer":
            if self._hmac_secret is None:
                raise ValueError("auth_mode='hmac_bearer' requires hmac_secret")
            tok = sign_hmac_bearer_token(self._hmac_secret, self._tenant_id)
            self._set_header_ci(headers, "Authorization", f"Bearer {tok}")
        elif self._auth_mode == "tenant_header":
            if self._hmac_secret is None:
                raise ValueError("auth_mode='tenant_header' requires hmac_secret")
            self._set_header_ci(headers, "X-Athena-Tenant", self._tenant_id)
            self._set_header_ci(
                headers,
                "X-Athena-Signature",
                sign_tenant_header(self._hmac_secret, self._tenant_id),
            )
        return headers

    def _request_raw(
        self,
        method: str,
        path: str,
        *,
        json_body: dict[str, Any] | None = None,
        query: dict[str, Any] | None = None,
        accept: str = "application/json",
    ) -> tuple[int, str, bytes]:
        if not path.startswith("/"):
            raise ValueError(f"request path must start with '/', got {path!r}")
        url = f"{self.base_url}{path}"
        if query:
            filtered = {k: str(v) for k, v in query.items() if v is not None}
            if filtered:
                url = f"{url}?{urllib.parse.urlencode(filtered)}"

        body_bytes: bytes | None = None
        if json_body is not None:
            body_bytes = json.dumps(json_body, separators=(",", ":")).encode("utf-8")

        req = urllib.request.Request(
            url,
            data=body_bytes,
            headers=self._build_headers(accept=accept, has_body=body_bytes is not None),
            method=method.upper(),
        )
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                return resp.status, resp.headers.get("Content-Type", ""), resp.read()
        except urllib.error.HTTPError as exc:
            try:
                raw = exc.read()
            finally:
                exc.close()
            payload: Any = None
            code = "HTTP_ERROR"
            message = raw.decode("utf-8", errors="replace").strip() or exc.reason
            try:
                payload = json.loads(raw.decode("utf-8"))
                if isinstance(payload, dict) and isinstance(payload.get("error"), dict):
                    code = str(payload["error"].get("code", code))
                    message = str(payload["error"].get("message", message))
            except Exception:
                pass
            if exc.code in (401, 403):
                raise AthenaAuthError(
                    exc.code, message, code=code, payload=payload
                ) from exc
            raise AthenaHttpError(
                exc.code, message, code=code, payload=payload
            ) from exc
        except urllib.error.URLError as exc:
            raise AthenaError(f"gateway transport error: {exc.reason}") from exc
        except (TimeoutError, OSError, http.client.HTTPException) as exc:
            raise AthenaError(f"gateway transport error: {exc}") from exc

    def _request_json(
        self,
        method: str,
        path: str,
        *,
        json_body: dict[str, Any] | None = None,
        query: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        _status, _ct, raw = self._request_raw(
            method, path, json_body=json_body, query=query, accept="application/json"
        )
        try:
            parsed = json.loads(raw.decode("utf-8"))
        except Exception as exc:
            raise AthenaError(f"invalid JSON response from {path}: {exc}") from exc
        if not isinstance(parsed, dict):
            raise AthenaError(f"expected JSON object from {path}, got {type(parsed).__name__}")
        return parsed

    def health(self) -> dict[str, Any]:
        """GET /v2/health."""
        return self._request_json("GET", "/v2/health")

    def openapi(self) -> dict[str, Any]:
        """GET /openapi.json."""
        return self._request_json("GET", "/openapi.json")

    def llms_txt(self) -> str:
        """GET /llms.txt."""
        _status, _ct, raw = self._request_raw("GET", "/llms.txt", accept="text/plain")
        return raw.decode("utf-8")

    def auth_md(self) -> str:
        """GET /auth.md."""
        _status, _ct, raw = self._request_raw("GET", "/auth.md", accept="text/markdown")
        return raw.decode("utf-8")

    def utcp_manual(self) -> dict[str, Any]:
        """GET /.well-known/utcp.json."""
        return self._request_json("GET", "/.well-known/utcp.json")

    def scrape(
        self,
        url: str,
        *,
        formats: list[str] | None = None,
        only_main_content: bool | None = None,
        query: str | None = None,
        bypass_cache: bool = False,
        sandbox: bool = False,
    ) -> dict[str, Any]:
        """POST /v2/scrape."""
        body: dict[str, Any] = {"url": url}
        if formats is not None:
            body["formats"] = list(formats)
        if only_main_content is not None:
            body["onlyMainContent"] = only_main_content
        if query is not None:
            body["query"] = query
        if bypass_cache:
            body["bypassCache"] = True
        if sandbox:
            body["sandbox"] = True
        return self._request_json("POST", "/v2/scrape", json_body=body)

    def extract(
        self,
        *,
        html: str | None = None,
        url: str | None = None,
        urls: list[str] | None = None,
        content: bytes | None = None,
        content_base64: str | None = None,
        content_type: str | None = None,
        filename: str | None = None,
        base_url: str | None = None,
        prompt: str | None = None,
        query: str | None = None,
        schema: dict[str, Any] | None = None,
        formats: list[str] | None = None,
        only_main_content: bool | None = None,
        sandbox: bool = False,
        extraction_mode: str | None = None,
    ) -> dict[str, Any]:
        """POST /v2/extract supporting HTML, URLs, binary bytes/base64, and JSON Schema."""
        if content is not None and content_base64 is not None:
            raise ValueError("pass either `content` bytes or `content_base64`, not both")
        body: dict[str, Any] = {}
        if html is not None:
            body["html"] = html
        if url is not None:
            body["url"] = url
        if urls is not None:
            body["urls"] = list(urls)
        if content is not None:
            body["content_base64"] = base64.b64encode(content).decode("ascii")
        elif content_base64 is not None:
            body["content_base64"] = content_base64
        if content_type is not None:
            body["content_type"] = content_type
        if filename is not None:
            body["filename"] = filename
        if base_url is not None:
            body["baseUrl"] = base_url
        if prompt is not None:
            body["prompt"] = prompt
        if query is not None:
            body["query"] = query
        if schema is not None:
            body["schema"] = schema
        if formats is not None:
            body["formats"] = list(formats)
        if only_main_content is not None:
            body["onlyMainContent"] = only_main_content
        if sandbox:
            body["sandbox"] = True
        if extraction_mode is not None:
            body["extractionMode"] = extraction_mode
        return self._request_json("POST", "/v2/extract", json_body=body)

    def map(
        self,
        url: str,
        *,
        limit: int | None = None,
        search: str | None = None,
        include_sitemap: bool | None = None,
    ) -> dict[str, Any]:
        """POST /v2/map."""
        body: dict[str, Any] = {"url": url}
        if limit is not None:
            body["limit"] = limit
        if search is not None:
            body["search"] = search
        if include_sitemap is not None:
            body["includeSitemap"] = include_sitemap
        return self._request_json("POST", "/v2/map", json_body=body)

    def crawl(
        self,
        url: str,
        *,
        limit: int | None = None,
        max_depth: int | None = None,
        formats: list[str] | None = None,
        only_main_content: bool | None = None,
        include_paths: list[str] | None = None,
        exclude_paths: list[str] | None = None,
    ) -> dict[str, Any]:
        """POST /v2/crawl (synchronous)."""
        body: dict[str, Any] = {"url": url, "async": False}
        if limit is not None:
            body["limit"] = limit
        if max_depth is not None:
            body["maxDepth"] = max_depth
        if formats is not None:
            body["formats"] = list(formats)
        if only_main_content is not None:
            body["onlyMainContent"] = only_main_content
        if include_paths is not None:
            body["includePaths"] = list(include_paths)
        if exclude_paths is not None:
            body["excludePaths"] = list(exclude_paths)
        return self._request_json("POST", "/v2/crawl", json_body=body)

    def crawl_async(
        self,
        url: str,
        *,
        limit: int | None = None,
        max_depth: int | None = None,
        formats: list[str] | None = None,
        only_main_content: bool | None = None,
        include_paths: list[str] | None = None,
        exclude_paths: list[str] | None = None,
        concurrency: int | None = None,
        webhook: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """POST /v2/crawl with `async: true` returning 202 Accepted job envelope."""
        body: dict[str, Any] = {"url": url, "async": True}
        if limit is not None:
            body["limit"] = limit
        if max_depth is not None:
            body["maxDepth"] = max_depth
        if formats is not None:
            body["formats"] = list(formats)
        if only_main_content is not None:
            body["onlyMainContent"] = only_main_content
        if include_paths is not None:
            body["includePaths"] = list(include_paths)
        if exclude_paths is not None:
            body["excludePaths"] = list(exclude_paths)
        if concurrency is not None:
            body["concurrency"] = concurrency
        if webhook is not None:
            body["webhook"] = webhook
        return self._request_json("POST", "/v2/crawl", json_body=body)

    def get_crawl_job(
        self,
        job_id: str,
        *,
        cursor: str | None = None,
        limit: int | None = None,
    ) -> dict[str, Any]:
        """GET /v2/crawl/{id}."""
        if not job_id or not job_id.strip():
            raise ValueError("job_id must be non-empty")
        encoded = urllib.parse.quote(job_id.strip(), safe="")
        return self._request_json(
            "GET",
            f"/v2/crawl/{encoded}",
            query={"cursor": cursor, "limit": limit},
        )

    def cancel_crawl_job(self, job_id: str) -> dict[str, Any]:
        """DELETE /v2/crawl/{id}."""
        if not job_id or not job_id.strip():
            raise ValueError("job_id must be non-empty")
        encoded = urllib.parse.quote(job_id.strip(), safe="")
        return self._request_json("DELETE", f"/v2/crawl/{encoded}")

    def search(
        self,
        query: str,
        *,
        limit: int | None = None,
        locale: str | None = None,
        allowed_domains: list[str] | None = None,
        excluded_domains: list[str] | None = None,
        scrape_options: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """POST /v2/search."""
        body: dict[str, Any] = {"query": query}
        if limit is not None:
            body["limit"] = limit
        if locale is not None:
            body["locale"] = locale
        if allowed_domains is not None:
            body["allowedDomains"] = list(allowed_domains)
        if excluded_domains is not None:
            body["excludedDomains"] = list(excluded_domains)
        if scrape_options is not None:
            body["scrapeOptions"] = scrape_options
        return self._request_json("POST", "/v2/search", json_body=body)
