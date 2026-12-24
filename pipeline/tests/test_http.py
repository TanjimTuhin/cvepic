"""HTTP client: retry with exponential backoff, no retry on client errors, atomic downloads."""

import pytest
import requests

from pipeline.sources.http import FetchError, HttpClient


class FakeResponse:
    def __init__(self, status=200, body=b"", json_data=None, fail_after=None, url=None):
        self.status_code = status
        self.url = url  # final URL after redirects; None = same as requested
        self._body = body
        self._json = json_data
        self._fail_after = fail_after
        self.closed = False

    def json(self):
        return self._json

    def iter_content(self, chunk_size=1):
        for i in range(0, len(self._body), 4):
            if self._fail_after is not None and i >= self._fail_after:
                raise requests.exceptions.ChunkedEncodingError("connection dropped")
            yield self._body[i : i + 4]

    def close(self):
        self.closed = True


class FakeSession:
    """Returns (or raises) the queued outcomes in order and records each call."""

    def __init__(self, outcomes):
        self.outcomes = list(outcomes)
        self.calls = []

    def get(self, url, **kwargs):
        self.calls.append((url, kwargs))
        outcome = self.outcomes.pop(0)
        if isinstance(outcome, Exception):
            raise outcome
        if outcome.url is None:
            outcome.url = url
        return outcome


def client(outcomes, **kwargs):
    sleeps = []
    session = FakeSession(outcomes)
    return HttpClient(session=session, sleep=sleeps.append, **kwargs), session, sleeps


def test_get_json_returns_data():
    c, session, sleeps = client([FakeResponse(json_data={"tag_name": "x"})])
    assert c.get_json("https://api.example/x") == {"tag_name": "x"}
    assert sleeps == []


def test_sends_a_generic_user_agent_and_a_timeout():
    c, session, _ = client([FakeResponse(json_data={})])
    c.get_json("https://api.example/x")
    kwargs = session.calls[0][1]
    assert kwargs["headers"]["User-Agent"] == "cvepic-pipeline"
    assert kwargs["timeout"]


@pytest.mark.parametrize("status", [500, 502, 503, 429])
def test_retries_server_errors_with_exponential_backoff(status):
    c, session, sleeps = client(
        [FakeResponse(status), FakeResponse(status), FakeResponse(json_data={"ok": 1})]
    )
    assert c.get_json("https://api.example/x") == {"ok": 1}
    assert sleeps == [1.0, 2.0]
    assert len(session.calls) == 3


def test_retries_connection_errors_and_timeouts():
    c, _, sleeps = client([
        requests.ConnectionError("reset"),
        requests.Timeout("slow"),
        FakeResponse(json_data=[]),
    ])
    assert c.get_json("https://api.example/x") == []
    assert sleeps == [1.0, 2.0]


def test_gives_up_after_five_attempts_with_a_clear_error():
    c, session, sleeps = client([FakeResponse(503)] * 5)
    with pytest.raises(FetchError, match=r"https://api.example/x.*5 attempts.*503"):
        c.get_json("https://api.example/x")
    assert len(session.calls) == 5
    assert sleeps == [1.0, 2.0, 4.0, 8.0]


@pytest.mark.parametrize("status", [400, 403, 404])
def test_does_not_retry_client_errors(status):
    c, session, sleeps = client([FakeResponse(status)])
    with pytest.raises(FetchError, match=str(status)):
        c.get_json("https://api.example/x")
    assert len(session.calls) == 1 and sleeps == []


def test_only_https_urls_are_fetched():
    c, session, _ = client([])
    with pytest.raises(FetchError, match="https"):
        c.get_json("http://api.example/x")
    assert session.calls == []


def test_redirect_to_plain_http_is_refused(tmp_path):
    resp = FakeResponse(body=b"data", url="http://mirror.example/a.zip")
    c, session, sleeps = client([resp])
    with pytest.raises(FetchError, match="redirected to a non-https URL"):
        c.download("https://dl.example/a.zip", tmp_path / "a.zip")
    assert len(session.calls) == 1 and sleeps == [] and resp.closed
    assert list(tmp_path.iterdir()) == []


def test_redirect_to_https_is_followed(tmp_path):
    c, _, _ = client([FakeResponse(body=b"data", url="https://objects.example/a.zip")])
    assert c.download("https://dl.example/a.zip", tmp_path / "a.zip") == 4


def test_download_larger_than_max_bytes_stops_early(tmp_path):
    c, session, sleeps = client([FakeResponse(body=b"x" * 64)])
    with pytest.raises(FetchError, match="more than 8 bytes"):
        c.download("https://dl.example/a.zip", tmp_path / "a.zip", max_bytes=8)
    assert len(session.calls) == 1 and sleeps == []  # not retried: it would fail again
    assert list(tmp_path.iterdir()) == []


def test_download_of_exactly_max_bytes_is_fine(tmp_path):
    c, _, _ = client([FakeResponse(body=b"x" * 8)])
    assert c.download("https://dl.example/a.zip", tmp_path / "a.zip", max_bytes=8) == 8


def test_download_writes_the_file(tmp_path):
    body = b"0123456789abcdef"
    c, session, _ = client([FakeResponse(body=body)])
    dest = tmp_path / "a.zip"
    assert c.download("https://dl.example/a.zip", dest) == len(body)
    assert dest.read_bytes() == body
    assert session.calls[0][1]["stream"] is True
    assert list(tmp_path.iterdir()) == [dest]


def test_download_retries_a_dropped_stream(tmp_path):
    body = b"0123456789abcdef"
    c, _, sleeps = client([FakeResponse(body=body, fail_after=8), FakeResponse(body=body)])
    dest = tmp_path / "a.zip"
    c.download("https://dl.example/a.zip", dest)
    assert dest.read_bytes() == body
    assert sleeps == [1.0]


def test_failed_download_leaves_no_partial_file(tmp_path):
    c, _, _ = client([FakeResponse(body=b"x" * 16, fail_after=8)] * 5)
    dest = tmp_path / "a.zip"
    with pytest.raises(FetchError):
        c.download("https://dl.example/a.zip", dest)
    assert list(tmp_path.iterdir()) == []


def test_failed_download_keeps_an_existing_file(tmp_path):
    dest = tmp_path / "a.zip"
    dest.write_bytes(b"old")
    c, _, _ = client([FakeResponse(404)])
    with pytest.raises(FetchError):
        c.download("https://dl.example/a.zip", dest)
    assert dest.read_bytes() == b"old"
