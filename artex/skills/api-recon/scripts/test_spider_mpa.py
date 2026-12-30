import os
import sys
import tempfile
import threading
import unittest
from contextlib import ExitStack
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from unittest.mock import patch

import spider_mpa


class SpiderOriginTests(unittest.TestCase):
    def test_origin_components(self):
        origin = spider_mpa.http_origin
        self.assertEqual(origin("HTTPS://App.Example/form"), origin("https://app.example:443/"))
        self.assertEqual(origin("http://[::1]/"), origin("http://[::1]:80/"))
        for other in ("http://app.example", "https://app.example:8443", "https://app.example.test"):
            with self.subTest(other=other):
                self.assertNotEqual(origin("https://app.example"), origin(other))
        for invalid in ("file:///tmp/page", "https:///empty", "http://app.example:bad"):
            self.assertIsNone(origin(invalid))

    def test_links_and_redirects_stay_on_origin(self):
        calls = []

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):
                calls.append((self.server.server_port, self.path, self.headers.get("Cookie")))
                if self.path in ("/move", "/leave"):
                    self.send_response(302)
                    self.send_header("Location", "/moved" if self.path == "/move" else other + "/redirect")
                    self.end_headers()
                    return
                self.send_response(200)
                self.send_header("Content-Type", "text/html")
                self.end_headers()
                if self.path == "/":
                    links = ["/page", other + "/link", "/move", "/leave"]
                    self.wfile.write("".join(f'<a href="{url}">link</a>' for url in links).encode())
                else:
                    self.wfile.write(b"<p>Local page</p>")

            def log_message(self, *args):
                pass

        with ExitStack() as stack:
            # Keep both ports reserved. The destination port starts with the
            # entire source port, which distinguishes origin and prefix matching.
            for _ in range(32):
                dest = HTTPServer(("127.0.0.1", 0), Handler)
                try:
                    source = HTTPServer(("127.0.0.1", dest.server_port // 10), Handler)
                    break
                except OSError:
                    dest.server_close()
            else:
                self.fail("could not reserve two loopback ports with a common prefix")

            for server in (source, dest):
                stack.enter_context(server)
                thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.02})
                thread.start()
                stack.callback(thread.join)
                stack.callback(server.shutdown)
            base = f"http://127.0.0.1:{source.server_port}"
            other = f"http://127.0.0.1:{dest.server_port}"
            directory = stack.enter_context(tempfile.TemporaryDirectory())
            cookie = "preference=compact"
            args = ["spider_mpa.py", base, directory, "--cookie", cookie, "--delay", "0"]
            with patch.object(sys, "argv", args), patch.dict(os.environ, {"no_proxy": "127.0.0.1"}):
                spider_mpa.main()

            self.assertCountEqual(
                calls, [(source.server_port, path, cookie) for path in ("/", "/page", "/move", "/moved", "/leave")]
            )
            self.assertEqual(set((Path(directory) / "links.txt").read_text().splitlines()), {"/", "/page", "/move"})


if __name__ == "__main__":
    unittest.main()
