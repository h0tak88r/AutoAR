"""Tests of the weights downloader. They use no network: the transport is a
stand-in, and every refusal is decided before a connection is opened."""

import hashlib
import http.server
import io
import os
import stat
import threading
import urllib.error
import urllib.request

import pytest

from jepa_service import fetch_weights as fw

BODY = b"weights " * 4096
DIGEST = hashlib.sha256(BODY).hexdigest()
URL = "https://weights.example/artex-jepa-base.safetensors?sig=secret-part"


class Response:
    def __init__(self, body=BODY, headers=None, url=URL):
        self._body, self.headers, self._url, self.reads = io.BytesIO(body), headers or {}, url, 0

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def geturl(self):
        return self._url

    def read(self, n):
        self.reads += 1
        return self._body.read(n)


class Opener:
    def __init__(self, response=None, error=None):
        self.response, self.error, self.requests = response, error, []

    def open(self, request, timeout=None):
        self.requests.append(request)
        if self.error:
            raise self.error
        return self.response


def names(directory):
    return sorted(p.name for p in directory.iterdir())


def test_installs_only_after_the_digest_matches(tmp_path):
    out = tmp_path / "model.safetensors"
    opener = Opener(Response(headers={"Content-Length": str(len(BODY))}))
    assert fw.fetch(URL, DIGEST.upper(), str(out), opener=opener) == "installed"
    assert out.read_bytes() == BODY
    assert names(tmp_path) == ["model.safetensors"]
    if os.name != "nt":
        assert stat.S_IMODE(out.stat().st_mode) == 0o640
    (request,) = opener.requests
    assert request.full_url == URL
    assert request.get_header("User-agent") == fw.USER_AGENT
    assert not request.has_header("Authorization")


def test_digest_mismatch_installs_nothing(tmp_path):
    out = tmp_path / "model.safetensors"
    with pytest.raises(fw.FetchError, match="SHA-256"):
        fw.fetch(URL, "0" * 64, str(out), opener=Opener(Response()))
    assert names(tmp_path) == []


def test_digest_mismatch_keeps_the_checkpoint_it_was_to_replace(tmp_path):
    out = tmp_path / "model.safetensors"
    out.write_bytes(b"trained here")
    with pytest.raises(fw.FetchError, match="SHA-256"):
        fw.fetch(URL, "0" * 64, str(out), force=True, opener=Opener(Response()))
    assert out.read_bytes() == b"trained here"
    assert names(tmp_path) == ["model.safetensors"]


@pytest.mark.parametrize("length", [str(len(BODY)), "9" * 5000])
def test_size_limit_from_the_header_reads_nothing(tmp_path, length):
    response = Response(headers={"Content-Length": length})
    with pytest.raises(fw.FetchError, match="larger than the limit"):
        fw.fetch(URL, DIGEST, str(tmp_path / "m"), max_bytes=len(BODY) - 1, opener=Opener(response))
    assert response.reads == 0
    assert names(tmp_path) == []


@pytest.mark.parametrize("length", ["-1", "1e3", "\u0663", "3"])
def test_the_announced_length_is_not_trusted(tmp_path, length):
    # A header that is malformed, or smaller than the body: the bytes are counted.
    out = tmp_path / "m"
    assert fw.fetch(URL, DIGEST, str(out), opener=Opener(Response(headers={"Content-Length": length}))) == "installed"
    out.unlink()
    with pytest.raises(fw.FetchError, match="larger than the limit"):
        fw.fetch(URL, DIGEST, str(out), max_bytes=len(BODY) - 1,
                 opener=Opener(Response(headers={"Content-Length": length})))
    assert names(tmp_path) == []


def test_size_limit_without_a_header(tmp_path):
    with pytest.raises(fw.FetchError, match="larger than the limit"):
        fw.fetch(URL, DIGEST, str(tmp_path / "m"), max_bytes=len(BODY) - 1, opener=Opener(Response()))
    assert names(tmp_path) == []


def test_deadline(tmp_path):
    with pytest.raises(fw.FetchError, match="took more than"):
        fw.fetch(URL, DIGEST, str(tmp_path / "m"), deadline=-1, opener=Opener(Response()))
    assert names(tmp_path) == []


def test_present_and_kept_download_nothing(tmp_path):
    out = tmp_path / "model.safetensors"
    out.write_bytes(BODY)
    opener = Opener(Response())
    assert fw.fetch(URL, DIGEST, str(out), opener=opener) == "present"

    out.write_bytes(b"trained here")
    assert fw.fetch(URL, DIGEST, str(out), opener=opener) == "kept"
    assert out.read_bytes() == b"trained here"
    assert opener.requests == []

    assert fw.fetch(URL, DIGEST, str(out), force=True, opener=opener) == "installed"
    assert out.read_bytes() == BODY
    assert names(tmp_path) == ["model.safetensors"]


@pytest.mark.parametrize("url", [
    "http://weights.example/m",
    "ftp://weights.example/m",
    "file:///etc/passwd",
    "data:text/plain,weights",
    "https:///m",
    "https://user:secret@weights.example/m",
    "https://[::1/m",
    "weights.example/m",
    "",
])
def test_only_https_urls_without_credentials(tmp_path, url):
    opener = Opener(Response())
    with pytest.raises(fw.FetchError, match="https://"):
        fw.fetch(url, DIGEST, str(tmp_path / "m"), opener=opener)
    assert opener.requests == []
    assert names(tmp_path) == []


@pytest.mark.parametrize("digest", ["", "abc", "0" * 63, "0" * 65, "g" * 64])
def test_digest_must_be_sha256_hex(tmp_path, digest):
    opener = Opener(Response())
    with pytest.raises(fw.FetchError, match="64 hexadecimal"):
        fw.fetch(URL, digest, str(tmp_path / "m"), opener=opener)
    assert opener.requests == []


def test_redirects_stay_on_https():
    handler = fw._HTTPSRedirects()
    request = urllib.request.Request(URL)
    assert handler.max_redirections == fw.MAX_REDIRECTS
    with pytest.raises(fw.FetchError):
        handler.redirect_request(request, None, 302, "Found", {}, "http://mirror.example/m")
    with pytest.raises(fw.FetchError):
        handler.redirect_request(request, None, 302, "Found", {}, "ftp://mirror.example/m")
    followed = handler.redirect_request(request, None, 302, "Found", {}, "https://mirror.example/m")
    assert followed.full_url == "https://mirror.example/m"


def test_final_url_must_be_https(tmp_path):
    with pytest.raises(fw.FetchError, match="https://"):
        fw.fetch(URL, DIGEST, str(tmp_path / "m"), opener=Opener(Response(url="http://mirror.example/m")))
    assert names(tmp_path) == []


def test_opener_has_no_handler_but_https(tmp_path):
    hits = []

    class Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            hits.append(self.path)
            self.send_response(200)
            self.end_headers()

        def log_message(self, format, *args):
            pass

    server = http.server.HTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        opener = fw._opener()
        local = tmp_path / "local.txt"
        local.write_text("local", encoding="utf-8")
        for url in (f"http://127.0.0.1:{server.server_address[1]}/m", local.as_uri(), "data:text/plain,weights"):
            with pytest.raises(urllib.error.URLError, match="unknown url type"):
                opener.open(url, timeout=5)
    finally:
        server.shutdown()
        server.server_close()
    assert hits == []


def test_a_failed_download_is_reported_without_the_url(tmp_path):
    for error, word in (
        (urllib.error.URLError("name not resolved"), "name not resolved"),
        (urllib.error.HTTPError(URL, 404, "Not Found", {}, None), "HTTP 404"),
        (TimeoutError(), "TimeoutError"),
    ):
        with pytest.raises(fw.FetchError) as info:
            fw.fetch(URL, DIGEST, str(tmp_path / "m"), opener=Opener(error=error))
        assert word in str(info.value)
        assert "secret-part" not in str(info.value) and "weights.example" not in str(info.value)
    assert names(tmp_path) == []


def test_leftovers_of_an_interrupted_run_are_removed(tmp_path):
    out = tmp_path / "model.safetensors"
    stale = tmp_path / ".model.safetensors.fetch-0123456789abcdef.tmp"
    stale.write_bytes(b"half a download")
    # Not this command's: the trainer's temporary file, another checkpoint's, a plain file.
    others = [tmp_path / ".model.safetensors.0123456789abcdef.tmp", tmp_path / ".other.safetensors.fetch-0123456789abcdef.tmp",
              tmp_path / "fetch-0123456789abcdef.tmp"]
    for path in others:
        path.write_bytes(b"x")
    out.write_bytes(b"trained here")
    assert fw.fetch(URL, DIGEST, str(out), opener=Opener(Response())) == "kept"
    assert not stale.exists() and all(path.exists() for path in others)

    stale.write_bytes(b"half a download")
    out.unlink()
    assert fw.fetch(URL, DIGEST, str(out), opener=Opener(Response())) == "installed"
    assert names(tmp_path) == sorted(["model.safetensors"] + [path.name for path in others])


def test_missing_directory_fails_before_connecting(tmp_path):
    opener = Opener(Response())
    with pytest.raises(fw.FetchError, match="cannot write beside"):
        fw.fetch(URL, DIGEST, str(tmp_path / "absent" / "m"), opener=opener)
    assert opener.requests == []


def test_output_must_be_a_regular_file(tmp_path):
    opener = Opener(Response())
    (tmp_path / "dir").mkdir()
    with pytest.raises(fw.FetchError, match="not a regular file"):
        fw.fetch(URL, DIGEST, str(tmp_path / "dir"), force=True, opener=opener)
    if os.name != "nt":
        target = tmp_path / "target"
        target.write_bytes(BODY)
        os.symlink(target, tmp_path / "link")
        with pytest.raises(fw.FetchError, match="not a regular file"):
            fw.fetch(URL, DIGEST, str(tmp_path / "link"), force=True, opener=opener)
    assert opener.requests == []


def test_main_exit_codes_and_messages(tmp_path, monkeypatch, capsys):
    out = tmp_path / "model.safetensors"
    args = ["--url", URL, "--sha256", DIGEST, "--out", str(out)]
    monkeypatch.setattr(fw, "_opener", lambda: Opener(Response()))

    assert fw.main(args) == 0
    assert "installed" in capsys.readouterr().out
    assert fw.main(args) == 0
    assert "already has this digest" in capsys.readouterr().out

    out.write_bytes(b"trained here")
    assert fw.main(args) == 0
    assert "was kept" in capsys.readouterr().out
    assert out.read_bytes() == b"trained here"
    assert fw.main(args + ["--force"]) == 0
    assert out.read_bytes() == BODY

    out.unlink()
    assert fw.main(["--url", URL, "--sha256", "0" * 64, "--out", str(out)]) == 1
    captured = capsys.readouterr()
    assert captured.err.startswith("artex-jepa fetch: ") and "SHA-256" in captured.err
    assert "secret-part" not in captured.out + captured.err
    assert not out.exists()
