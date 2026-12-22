"""Downloads a published checkpoint and installs it once its SHA-256 matches.

Run as: python -m jepa_service.fetch_weights --url URL --sha256 HEX --out PATH

A one-off command, separate from the scoring service, which never calls it
and opens no outbound connection. HTTPS only, redirects included, and at most
MAX_BYTES. The file appears at PATH, with mode 0640, only after its digest
was checked. A checkpoint that is already at PATH is kept, and the command
still ends with code 0, unless --force is given. Standard library only.
"""

import argparse
import contextlib
import hashlib
import hmac
import http.client
import os
import re
import secrets
import ssl
import stat
import sys
import time
import urllib.error
import urllib.request
from urllib.parse import urlsplit

MAX_BYTES = 512 << 20
MAX_REDIRECTS = 5
IDLE_TIMEOUT = 30  # seconds without a byte from the server
DEADLINE = 900  # seconds for the whole download
CHUNK = 1 << 16
FILE_MODE = 0o640  # the service reads the checkpoint through its group
SHA256_HEX = re.compile(r"[0-9a-f]{64}")
TMP_SUFFIX = re.compile(r"fetch-[0-9a-f]{16}\.tmp")
USER_AGENT = "artex-jepa-fetch"


class FetchError(Exception):
    """A refusal or a failed download. The message never holds the URL."""


def check_url(url, what="the URL"):
    """Refuses anything but an https URL with a host and no credentials."""
    try:
        parts = urlsplit(url)
        ok = parts.scheme == "https" and parts.hostname and parts.username is None and parts.password is None
    except ValueError:
        ok = False
    if not ok:
        raise FetchError(f"{what} must be https://host/path, without credentials")


class _HTTPSRedirects(urllib.request.HTTPRedirectHandler):
    """Follows a redirect only to another https URL."""

    max_redirections = MAX_REDIRECTS

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        check_url(newurl, "a redirect")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def _opener():
    """An opener that speaks https only: it has no http, ftp, file or data handler."""
    opener = urllib.request.OpenerDirector()
    for handler in (
        urllib.request.ProxyHandler(),
        urllib.request.UnknownHandler(),
        urllib.request.HTTPSHandler(context=ssl.create_default_context()),
        urllib.request.HTTPDefaultErrorHandler(),
        _HTTPSRedirects(),
        urllib.request.HTTPErrorProcessor(),
    ):
        opener.add_handler(handler)
    return opener


def _sha256_of(path):
    """Digest of the regular file at path, None when nothing is there."""
    try:
        fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
    except FileNotFoundError:
        return None
    except OSError:  # a link, or on Windows a directory
        raise FetchError("the output path exists and is not a regular file") from None
    if not stat.S_ISREG(os.fstat(fd).st_mode):
        os.close(fd)
        raise FetchError("the output path exists and is not a regular file")
    digest = hashlib.sha256()
    with os.fdopen(fd, "rb") as f:
        for chunk in iter(lambda: f.read(CHUNK), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _remove_leftovers(directory, prefix):
    """Removes the temporary files an interrupted download left behind.

    A killed run cannot remove its own, and each can be as large as the limit:
    on a small checkpoint volume a few of them would leave no room.
    """
    with contextlib.suppress(OSError):
        for name in os.listdir(directory):
            if name.startswith(prefix) and TMP_SUFFIX.fullmatch(name[len(prefix):]):
                with contextlib.suppress(OSError):
                    os.unlink(os.path.join(directory, name))


def _reason(err):
    if isinstance(err, urllib.error.HTTPError):
        return f"HTTP {err.code}"
    if isinstance(err, urllib.error.URLError):
        return str(err.reason)
    return getattr(err, "strerror", None) or type(err).__name__


def fetch(url, sha256, out, force=False, max_bytes=MAX_BYTES, deadline=DEADLINE, opener=None):
    """Installs the file at url as out. Returns "installed", "present" or "kept".

    present: out already has that digest. kept: out holds something else and
    force is false. Nothing is downloaded in either case.
    """
    want = sha256.strip().lower()
    if not SHA256_HEX.fullmatch(want):
        raise FetchError("the digest must be 64 hexadecimal characters")
    check_url(url)
    # The temporary file goes beside out, so that the final rename stays on
    # one filesystem.
    directory, prefix = os.path.dirname(os.path.abspath(out)), f".{os.path.basename(out)}."
    _remove_leftovers(directory, prefix)
    have = _sha256_of(out)
    if have == want:
        return "present"
    if have is not None and not force:
        return "kept"

    # Created before any connection: an unwritable directory costs no download.
    tmp = os.path.join(directory, f"{prefix}fetch-{secrets.token_hex(8)}.tmp")
    try:
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    except OSError as err:
        raise FetchError(f"cannot write beside the output path ({_reason(err)})") from None
    request = urllib.request.Request(url, headers={"User-Agent": USER_AGENT, "Accept-Encoding": "identity"})
    end = time.monotonic() + deadline
    try:
        with os.fdopen(fd, "wb") as f:
            with (opener or _opener()).open(request, timeout=IDLE_TIMEOUT) as resp:
                check_url(resp.geturl(), "a redirect")
                # An announced size over the limit ends it before the first byte.
                # Any other header is not trusted: the count below decides.
                length = resp.headers.get("Content-Length", "")
                if length.isascii() and length.isdigit() and (len(length) > 18 or int(length) > max_bytes):
                    raise FetchError(f"the file is larger than the limit of {max_bytes} bytes")
                digest, size = hashlib.sha256(), 0
                while chunk := resp.read(CHUNK):
                    size += len(chunk)
                    if size > max_bytes:
                        raise FetchError(f"the file is larger than the limit of {max_bytes} bytes")
                    if time.monotonic() > end:
                        raise FetchError(f"the download took more than {deadline} seconds")
                    digest.update(chunk)
                    f.write(chunk)
            if not hmac.compare_digest(digest.hexdigest(), want):
                raise FetchError("the SHA-256 of the download does not match, nothing was installed")
            f.flush()
            os.fsync(f.fileno())
        os.chmod(tmp, FILE_MODE)
        os.replace(tmp, out)
    except BaseException as err:
        with contextlib.suppress(OSError):
            os.unlink(tmp)
        # URLError, a TLS failure and a timeout are all OSError.
        if isinstance(err, (OSError, http.client.HTTPException)):
            raise FetchError(f"the download failed ({_reason(err)})") from None
        raise
    return "installed"


def _parser():
    p = argparse.ArgumentParser(prog="python -m jepa_service.fetch_weights", description=__doc__.splitlines()[0])
    p.add_argument("--url", required=True, help="https URL of the checkpoint")
    p.add_argument("--sha256", required=True, help="its SHA-256, 64 hexadecimal characters")
    p.add_argument("--out", required=True, help="where to install it")
    p.add_argument("--force", action="store_true", help="replace a different checkpoint that is already there")
    return p


def main(argv=None):
    args = _parser().parse_args(argv)
    try:
        result = fetch(args.url, args.sha256, args.out, force=args.force)
    except FetchError as err:
        print(f"artex-jepa fetch: {err}", file=sys.stderr)
        return 1
    print("artex-jepa fetch: " + {
        "installed": f"installed {args.out}",
        "present": f"{args.out} already has this digest, nothing downloaded",
        "kept": f"{args.out} holds another checkpoint and was kept, pass --force to replace it",
    }[result], flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
