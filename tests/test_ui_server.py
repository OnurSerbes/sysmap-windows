"""Arayüz sunucusu: yalnızca okuma, yalnızca yerel, yalnızca beklenen dosyalar."""
import http.client
import http.server
import json
import os
import tempfile
import threading
import unittest

from sysmap.ui.server import make_handler


class UIServer(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        with open(os.path.join(cls.tmp.name, "analysis-20260101-000000.json"), "w", encoding="utf-8") as f:
            json.dump({"nodes": [], "edges": []}, f)
        with open(os.path.join(cls.tmp.name, "secret.txt"), "w", encoding="utf-8") as f:
            f.write("gizli")
        cls.httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), None)
        cls.port = cls.httpd.server_address[1]
        cls.httpd.RequestHandlerClass = make_handler(cls.tmp.name, cls.port)
        threading.Thread(target=cls.httpd.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls):
        cls.httpd.shutdown()
        cls.httpd.server_close()
        cls.tmp.cleanup()

    def req(self, method, path, host=None):
        c = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        c.putrequest(method, path, skip_host=True)
        c.putheader("Host", host or f"127.0.0.1:{self.port}")
        c.endheaders()
        r = c.getresponse()
        body = r.read()
        c.close()
        return r.status, body

    def test_index_and_list(self):
        self.assertEqual(self.req("GET", "/")[0], 200)
        st, body = self.req("GET", "/api/analyses")
        self.assertEqual(st, 200)
        self.assertEqual(json.loads(body)[0]["name"], "analysis-20260101-000000.json")

    def test_analysis_fetch(self):
        st, _ = self.req("GET", "/api/analysis?name=analysis-20260101-000000.json")
        self.assertEqual(st, 200)

    def test_rejects_traversal_and_other_files(self):
        for name in ("secret.txt", "..%5C..%5Cwindows%5Cwin.ini", "analysis-x.json/../secret.txt"):
            st, _ = self.req("GET", f"/api/analysis?name={name}")
            self.assertIn(st, (400, 404), name)
        self.assertEqual(self.req("GET", "/secret.txt")[0], 404)

    def test_rejects_foreign_host(self):
        self.assertEqual(self.req("GET", "/", host="evil.example:80")[0], 403)

    def test_no_write_methods(self):
        for m in ("POST", "PUT", "DELETE"):
            self.assertEqual(self.req(m, "/api/analyses")[0], 501, m)


if __name__ == "__main__":
    unittest.main()
