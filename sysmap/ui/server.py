"""Yerel, SALT OKUNUR web arayüzü sunucusu.

- Yalnızca 127.0.0.1'e bağlanır, yalnızca GET kabul eder.
- Yalnızca sabit statik dosyaları ve snapshots/analysis-*.json dosyalarını sunar.
- Host başlığı doğrulanır (DNS rebinding'e karşı).
- Hiçbir uç nokta sistemi değiştirmez; arayüzdeki komutlar yalnızca kopyalanabilir metindir.
"""
import glob
import http.server
import json
import os
import re
import urllib.parse
import webbrowser

from ..i18n import get_lang, msg

STATIC_DIR = os.path.join(os.path.dirname(__file__), "static")
STATIC_FILES = {"/": ("index.html", "text/html; charset=utf-8"),
                "/index.html": ("index.html", "text/html; charset=utf-8"),
                "/app.js": ("app.js", "text/javascript; charset=utf-8"),
                "/style.css": ("style.css", "text/css; charset=utf-8")}
NAME_RE = re.compile(r"^analysis-[\w-]+\.json$")


def make_handler(data_dir: str, port: int):
    allowed_hosts = {f"127.0.0.1:{port}", f"localhost:{port}"}

    class Handler(http.server.BaseHTTPRequestHandler):
        server_version = "sysmap-ui"

        def log_message(self, fmt, *args):
            pass

        def _send(self, code, body: bytes, ctype: str):
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Content-Security-Policy",
                             "default-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'")
            self.end_headers()
            self.wfile.write(body)

        def _json(self, obj, code=200):
            self._send(code, json.dumps(obj, ensure_ascii=False).encode("utf-8"), "application/json; charset=utf-8")

        def do_GET(self):
            if self.headers.get("Host") not in allowed_hosts:
                return self._send(403, b"forbidden", "text/plain")
            u = urllib.parse.urlparse(self.path)
            if u.path in STATIC_FILES:
                name, ctype = STATIC_FILES[u.path]
                with open(os.path.join(STATIC_DIR, name), "rb") as f:
                    return self._send(200, f.read(), ctype)
            if u.path == "/api/analyses":
                items = []
                for p in sorted(glob.glob(os.path.join(data_dir, "analysis-*.json")), reverse=True):
                    st = os.stat(p)
                    items.append({"name": os.path.basename(p), "size": st.st_size})
                return self._json(items)
            if u.path == "/api/analysis":
                name = (urllib.parse.parse_qs(u.query).get("name") or [""])[0]
                if not NAME_RE.match(name):
                    return self._json({"error": "invalid name"}, 400)
                path = os.path.join(data_dir, name)
                if not os.path.isfile(path):
                    return self._json({"error": "not found"}, 404)
                with open(path, "rb") as f:
                    return self._send(200, f.read(), "application/json; charset=utf-8")
            return self._send(404, b"not found", "text/plain")

    return Handler


def serve(data_dir: str = "snapshots", port: int = 8765, open_browser: bool = True):
    data_dir = os.path.abspath(data_dir)
    httpd = http.server.ThreadingHTTPServer(("127.0.0.1", port), make_handler(data_dir, port))
    url = f"http://127.0.0.1:{port}/#lang={get_lang()}"
    print(msg("cli.ui_running", url=url))
    print(msg("cli.ui_data_dir", path=data_dir))
    if open_browser:
        webbrowser.open(url)
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        httpd.server_close()
