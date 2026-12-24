"""Small HTTP client for the pipeline: https only (also after redirects), retry with exponential
backoff, atomic size-capped downloads.

Retries connection errors, timeouts, HTTP 429 and 5xx; never retries other 4xx. Sends a generic
User-Agent and no credentials.
"""

from __future__ import annotations

import os
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any

import requests

USER_AGENT = "cvepic-pipeline"
RETRY_STATUS = {429, 500, 502, 503, 504}
CHUNK = 1024 * 1024


class FetchError(Exception):
    """A source could not be fetched. The message says which URL and why."""


class _Retryable(Exception):
    pass


class HttpClient:
    def __init__(
        self,
        session: Any = None,
        *,
        attempts: int = 5,
        backoff: float = 1.0,
        timeout: float = 60.0,
        sleep: Callable[[float], None] = time.sleep,
    ) -> None:
        self.session = session if session is not None else requests.Session()
        self.attempts = attempts
        self.backoff = backoff
        self.timeout = timeout
        self.sleep = sleep

    def get_json(self, url: str) -> Any:
        def once() -> Any:
            resp = self._get(url, stream=False)
            try:
                return resp.json()
            except ValueError as exc:
                raise FetchError(f"{url}: response is not JSON") from exc
            finally:
                resp.close()

        return self._with_retry(url, once)

    def download(self, url: str, dest: Path, max_bytes: int | None = None) -> int:
        """Stream url into dest. dest only changes when the whole body arrived.

        Stops (without retrying) once more than max_bytes arrive.
        """
        dest = Path(dest)
        part = dest.with_name(dest.name + ".part")

        def once() -> int:
            resp = self._get(url, stream=True)
            size = 0
            try:
                with open(part, "wb") as f:
                    for chunk in resp.iter_content(chunk_size=CHUNK):
                        size += len(chunk)
                        if max_bytes is not None and size > max_bytes:
                            raise FetchError(f"{url}: sent more than {max_bytes} bytes")
                        f.write(chunk)
            except FetchError:
                part.unlink(missing_ok=True)
                raise
            except (requests.RequestException, OSError) as exc:
                part.unlink(missing_ok=True)
                raise _Retryable(f"download interrupted: {exc}") from exc
            finally:
                resp.close()
            os.replace(part, dest)
            return size

        try:
            return self._with_retry(url, once)
        finally:
            part.unlink(missing_ok=True)

    # --- internals ------------------------------------------------------------

    def _get(self, url: str, *, stream: bool) -> Any:
        try:
            resp = self.session.get(
                url, stream=stream, timeout=self.timeout, headers={"User-Agent": USER_AGENT}
            )
        except (requests.ConnectionError, requests.Timeout) as exc:
            raise _Retryable(f"{type(exc).__name__}: {exc}") from exc
        final_url = getattr(resp, "url", None) or url
        if not str(final_url).startswith("https://"):
            resp.close()
            raise FetchError(f"{url}: redirected to a non-https URL ({final_url})")
        status = resp.status_code
        if status in RETRY_STATUS:
            resp.close()
            raise _Retryable(f"HTTP {status}")
        if status >= 400:
            resp.close()
            raise FetchError(f"{url}: HTTP {status}")
        return resp

    def _with_retry(self, url: str, fn: Callable[[], Any]) -> Any:
        if not url.startswith("https://"):
            raise FetchError(f"{url}: only https:// URLs are fetched")
        last = ""
        for attempt in range(self.attempts):
            try:
                return fn()
            except _Retryable as exc:
                last = str(exc)
                if attempt < self.attempts - 1:
                    self.sleep(self.backoff * 2**attempt)
        raise FetchError(f"{url}: failed after {self.attempts} attempts (last: {last})")
