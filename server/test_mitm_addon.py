#!/usr/bin/env python3
"""
Tests for mitm_addon's LAB_NOINJECT switch.

Why: every 200 text/html response through the proxy gets the script
injection ("VPNLAB-INJECTED"), which is the in-path-manipulation evidence
for the baseline demo. For clean captures the addon accepts LAB_NOINJECT=1:
the script injection is skipped while every other manipulation (ad-block
403, redirect rewrite, header marking, LAB_HIJACK) stays active.

The module reads its environment at import time (like LAB_HIJACK), so each
case reloads mitm_addon under a controlled environment. Flows are faked
(value objects only) so the real addon functions run without a live proxy.

Run:  python3 server/test_mitm_addon.py
"""

from __future__ import annotations

import importlib
import os
import unittest
from types import SimpleNamespace

import mitm_addon

ENV_KEYS = ("LAB_NOINJECT", "LAB_HIJACK", "LAB_ATTACKER")


class FakeResponse:
    """The subset of mitmproxy.http.Response the addon touches."""

    def __init__(self, status_code: int, body: str, headers: dict) -> None:
        self.status_code = status_code
        self.headers = headers
        self._body = body

    def get_text(self) -> str:
        return self._body

    def set_text(self, text: str) -> None:
        self._body = text

    @property
    def text(self) -> str:
        return self._body


class FakeRequest:
    """The subset of mitmproxy.http.Request the addon touches."""

    def __init__(self, host: str, port: int, path: str) -> None:
        self.host = host
        self.port = port
        self.path = path
        self.pretty_host = host
        self.headers = {"Host": f"{host}:{port}"}


def make_flow(host: str = "http.lab.test", path: str = "/baseline",
              status_code: int = 200, body: str = "<html><body>VPNLAB-BASELINE</body></html>",
              headers: dict | None = None) -> SimpleNamespace:
    resp_headers = {"Content-Type": "text/html"}
    if headers:
        resp_headers.update(headers)
    return SimpleNamespace(
        request=FakeRequest(host, 8080, path),
        response=FakeResponse(status_code, body, resp_headers),
    )


class MitmAddonTest(unittest.TestCase):

    def setUp(self) -> None:
        self.saved = {key: os.environ.get(key) for key in ENV_KEYS}
        for key in ENV_KEYS:
            os.environ.pop(key, None)
        importlib.reload(mitm_addon)

    def tearDown(self) -> None:
        for key, value in self.saved.items():
            if value is None:
                os.environ.pop(key, None)
            else:
                os.environ[key] = value
        importlib.reload(mitm_addon)

    # ---- default behavior (unchanged) --------------------------------------

    def test_injects_marker_by_default(self) -> None:
        flow = make_flow()
        mitm_addon.response(flow)
        self.assertIn("VPNLAB-INJECTED", flow.response.text)
        self.assertIn("<script", flow.response.text)
        self.assertIn("VPNLAB-BASELINE", flow.response.text)

    def test_ad_block_403_by_default(self) -> None:
        flow = make_flow(host="ads.lab.test", path="/ads", body="unused")
        mitm_addon.request(flow)
        self.assertEqual(403, flow.response.status_code)
        self.assertIn("VPNLAB-REWRITTEN", flow.response.text)

    # ---- LAB_NOINJECT=1 -----------------------------------------------------

    def test_lab_noinject_disables_the_injection(self) -> None:
        os.environ["LAB_NOINJECT"] = "1"
        importlib.reload(mitm_addon)
        flow = make_flow()
        mitm_addon.response(flow)
        self.assertNotIn("VPNLAB-INJECTED", flow.response.text)
        self.assertNotIn("<script", flow.response.text)
        self.assertIn("VPNLAB-BASELINE", flow.response.text)

    def test_lab_noinject_keeps_ad_blocking(self) -> None:
        os.environ["LAB_NOINJECT"] = "1"
        importlib.reload(mitm_addon)
        flow = make_flow(host="ads.lab.test", path="/ads", body="unused")
        mitm_addon.request(flow)
        self.assertEqual(403, flow.response.status_code)
        self.assertIn("VPNLAB-REWRITTEN", flow.response.text)

    def test_lab_noinject_keeps_redirect_rewrite(self) -> None:
        os.environ["LAB_NOINJECT"] = "1"
        importlib.reload(mitm_addon)
        flow = make_flow(status_code=302, body="",
                         headers={"Location": "http://shop.lab.test:8080/shop"})
        mitm_addon.response(flow)
        self.assertEqual(mitm_addon.PARTNER_TARGET, flow.response.headers["Location"])

    def test_lab_noinject_keeps_proxy_evidence_headers(self) -> None:
        os.environ["LAB_NOINJECT"] = "1"
        importlib.reload(mitm_addon)
        flow = make_flow()
        mitm_addon.request(flow)
        mitm_addon.response(flow)
        self.assertEqual("rewritten", flow.request.headers["X-VPNLab"])
        self.assertEqual("rewritten", flow.response.headers["X-VPNLab"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
