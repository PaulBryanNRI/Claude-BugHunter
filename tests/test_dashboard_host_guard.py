"""The offensive-osint dashboard scans an operator-named path and returns the
secret values it finds, over unauthenticated POST endpoints. It binds to
127.0.0.1, but never validated the request Host header, so a DNS-rebinding page
(rebound to 127.0.0.1) was same-origin and could read ~/.aws/credentials, .env,
etc. The handler must reject any request whose Host is not the bound loopback
address. Reported in GHSA-4wf7-g5hc-fwv5 (@giri-kondisetty) and
GHSA-vf2h-gj32-wqpj (@Johnnnny0823)."""
import http.client
import importlib.util
import os
import threading
import unittest
from http.server import ThreadingHTTPServer

_DASH = os.path.join(
    os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
    "skills", "offensive-osint", "scripts", "dashboard.py",
)
_spec = importlib.util.spec_from_file_location("osint_dashboard", _DASH)
dashboard = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(dashboard)


class HostAllowedTests(unittest.TestCase):
    SRV = ("127.0.0.1", 8765)

    def test_loopback_hosts_allowed(self):
        for h in ("127.0.0.1:8765", "localhost:8765", "LOCALHOST:8765"):
            self.assertTrue(dashboard._host_allowed(h, self.SRV), h)

    def test_foreign_host_rejected(self):
        for h in ("evil.attacker.com", "evil.attacker.com:8765", "other-site.example:8765"):
            self.assertFalse(dashboard._host_allowed(h, self.SRV), h)

    def test_missing_host_rejected(self):
        self.assertFalse(dashboard._host_allowed(None, self.SRV))
        self.assertFalse(dashboard._host_allowed("", self.SRV))

    def test_wrong_port_rejected(self):
        self.assertFalse(dashboard._host_allowed("127.0.0.1:9999", self.SRV))

    def test_wildcard_bind_is_never_an_allowed_host(self):
        # Browsers route http://0.0.0.0:<port>/ to loopback ("0.0.0.0-day"); a
        # wildcard bind must not whitelist that Host for a hostile page.
        self.assertFalse(dashboard._host_allowed("0.0.0.0:8765", ("0.0.0.0", 8765)))
        self.assertFalse(dashboard._host_allowed("[::]:8765", ("::", 8765)))
        self.assertTrue(dashboard._host_allowed("127.0.0.1:8765", ("0.0.0.0", 8765)))

    def test_specific_bind_address_allowed(self):
        self.assertTrue(dashboard._host_allowed("192.0.2.10:8765", ("192.0.2.10", 8765)))
        self.assertTrue(dashboard._host_allowed("[fd00::1]:8765", ("fd00::1", 8765)))


class ScanTextCapTests(unittest.TestCase):
    def test_pasted_findings_are_capped(self):
        fake = [{"severity": "low", "category": "x", "source": "<pasted>", "line": i}
                for i in range(dashboard.MAX_FINDINGS + 10)]
        orig = dashboard.scan_text
        dashboard.scan_text = lambda blob, source: iter(fake)
        try:
            out = dashboard.run_scan_text("x")
        finally:
            dashboard.scan_text = orig
        self.assertTrue(out["truncated"])
        self.assertEqual(out["summary"]["total"], dashboard.MAX_FINDINGS)


class HostGuardIntegrationTests(unittest.TestCase):
    """A live request with a spoofed Host must get 403, not a scan result."""

    def setUp(self):
        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), dashboard.Handler)
        self.port = self.httpd.server_address[1]
        self.t = threading.Thread(target=self.httpd.serve_forever, daemon=True)
        self.t.start()

    def tearDown(self):
        self.httpd.shutdown()
        self.httpd.server_close()

    def _post(self, host_header, content_type="application/json", headers=None):
        c = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        h = {"Host": host_header, "Content-Type": content_type}
        h.update(headers or {})
        c.request("POST", "/api/scan", body='{"path":"/etc/hostname"}', headers=h)
        r = c.getresponse()
        status = r.status
        r.read()
        c.close()
        return status

    def test_spoofed_host_is_forbidden(self):
        self.assertEqual(self._post("evil.attacker.com"), 403)

    def test_correct_host_is_not_forbidden(self):
        self.assertNotEqual(self._post(f"127.0.0.1:{self.port}"), 403)

    def test_cross_site_simple_post_is_rejected(self):
        # text/plain and form posts need no CORS preflight, so a page on any site
        # could send them with Host 127.0.0.1 — they must not reach the API.
        for ct in ("text/plain", "application/x-www-form-urlencoded", "multipart/form-data"):
            self.assertEqual(self._post(f"127.0.0.1:{self.port}", content_type=ct), 415, ct)

    def test_json_with_charset_is_accepted(self):
        self.assertEqual(
            self._post(f"127.0.0.1:{self.port}", content_type="application/json; charset=utf-8"), 200)

    def test_oversized_body_is_rejected(self):
        c = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        c.putrequest("POST", "/api/scan-text", skip_host=True)
        c.putheader("Host", f"127.0.0.1:{self.port}")
        c.putheader("Content-Type", "application/json")
        c.putheader("Content-Length", str(dashboard.MAX_BODY_BYTES + 1))
        c.endheaders()
        r = c.getresponse()
        self.assertEqual(r.status, 413)
        r.read()
        c.close()


if __name__ == "__main__":
    unittest.main()
