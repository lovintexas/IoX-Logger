import http.client
import importlib
import json
import logging
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from types import SimpleNamespace, ModuleType
from unittest.mock import patch

from iox_logger_auth import read_credentials, save_password, check_password, read_program_credentials
from iox_logger_setup import (
    ACCESS_NOTICE, WEB_NOTICE, CREDENTIALS_NOTICE, InitialSetupCode,
    SetupCodeError, LoggerSetupNotices, local_editor_url, install_setup_log_filter,
)


class FakeNotices(dict):
    def __init__(self):
        super().__init__(unrelated="other notice")
        self.writes = []

    def __setitem__(self, key, value):
        self.writes.append(("set", key))
        super().__setitem__(key, value)

    def delete(self, key):
        self.writes.append(("delete", key))
        del self[key]


class Platform:
    def __init__(self):
        self.Notices = FakeNotices()
        self.doc = ""
        self.documents = 0

    def setCustomParamsDoc(self, document):
        self.doc = document
        self.documents += 1


class SetupTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.path = Path(self.temp.name)
        self.setup = InitialSetupCode(self.path)
        self.poly = Platform()
        self.url = "https://192.168.1.50:8765/"
        self.notices = LoggerSetupNotices(
            self.poly, self.setup, "<h2>Existing help</h2>",
            editor_url=self.url,
        )

    def test_permission_disabled_does_not_issue_a_code_or_claim_editor_running(self):
        self.notices.sync("denied", "blocked", "unknown")
        self.assertIn("Allow Unrestricted ISY Access by Node Server", self.poly.Notices[ACCESS_NOTICE])
        self.assertIn("restart", self.poly.Notices[ACCESS_NOTICE])
        self.assertNotIn(WEB_NOTICE, self.poly.Notices)
        self.assertIsNone(self.setup.code)
        self.assertNotIn("ioxsetup-", self.poly.doc)
        self.notices.sync("restart", "blocked", "unknown")
        self.assertIn("Restart", self.poly.Notices[ACCESS_NOTICE])
        self.notices.sync("ready", "running", "missing")
        self.assertNotIn(ACCESS_NOTICE, self.poly.Notices)
        self.assertIn(self.setup.code, self.poly.Notices[WEB_NOTICE])

    def test_first_run_missing_credentials_and_completion(self):
        self.notices.sync("ready", "running", "missing")
        code = self.setup.code
        self.assertIn(code, self.poly.Notices[WEB_NOTICE])
        self.assertIn('href="' + self.url + '"', self.poly.Notices[WEB_NOTICE])
        self.assertIn(code, self.poly.doc)
        self.assertIn("Program Monitor", self.poly.Notices[CREDENTIALS_NOTICE])
        self.assertIn("not Portal credentials", self.poly.Notices[CREDENTIALS_NOTICE])
        self.assertIn("<h2>Existing help</h2>", self.poly.doc)
        self.setup.complete("192.168.1.10", code, "first time secure password")
        self.notices.sync("ready", "running", "missing")
        self.assertNotIn(WEB_NOTICE, self.poly.Notices)
        self.assertNotIn(code, self.poly.doc)
        self.assertIn(self.url, self.poly.doc)
        self.assertIn(CREDENTIALS_NOTICE, self.poly.Notices)
        self.notices.sync("ready", "running", "restart")
        self.assertIn("Restart IoX Logger", self.poly.Notices[CREDENTIALS_NOTICE])
        self.notices.sync("ready", "running", "connecting")
        self.assertNotIn(CREDENTIALS_NOTICE, self.poly.Notices)
        self.notices.sync("ready", "running", "connected")
        self.assertEqual(self.poly.Notices, {"unrelated":"other notice"})
        self.assertIn("event subscription is connected", self.poly.doc)
        with self.assertRaisesRegex(SetupCodeError, "already exists"):
            self.setup.complete("192.168.1.10", code, "different secure password")
        self.assertTrue(check_password("first time secure password", *read_credentials(self.path)))

    def test_existing_password_and_missing_event_subscription(self):
        save_password(self.path, "existing secure password")
        self.notices.sync("ready", "running", "connected")
        self.assertIsNone(self.setup.code)
        self.assertNotIn(WEB_NOTICE, self.poly.Notices)
        self.notices.sync("ready", "running", "not_connected")
        warning = self.poly.Notices[CREDENTIALS_NOTICE]
        self.assertIn("not connected", warning)
        self.assertIn("polling", warning)
        self.assertNotIn("incorrect", warning)
        self.notices.sync("ready", "running", "connected")
        self.assertNotIn(CREDENTIALS_NOTICE, self.poly.Notices)
        self.assertTrue(check_password("existing secure password", *read_credentials(self.path)))

    def test_expiry_scrubs_code_and_restart_generates_new_one(self):
        with patch("iox_logger_setup.time.monotonic", return_value=100):
            self.notices.sync("ready", "running", "missing")
        code = self.setup.code
        with patch("iox_logger_setup.time.monotonic", return_value=1000):
            self.notices.sync("ready", "running", "missing")
            self.assertIsNone(self.setup.code)
            self.assertNotIn(code, self.poly.doc)
            self.assertNotIn(code, self.poly.Notices[WEB_NOTICE])
            self.assertIn("expired", self.poly.Notices[WEB_NOTICE])
            with self.assertRaisesRegex(SetupCodeError, "expired"):
                self.setup.complete("192.168.1.10", code, "secure password test")
            restarted = InitialSetupCode(self.path)
            restarted.issue()
            self.assertIsNotNone(restarted.code)
            self.assertNotEqual(restarted.code, code)

    def test_rate_limit_and_no_password_creation_without_code(self):
        self.setup.issue()
        for _ in range(5):
            with self.assertRaisesRegex(SetupCodeError, "Incorrect"):
                self.setup.complete("192.168.1.10", "", "secure test password")
        with self.assertRaises(SetupCodeError) as cm:
            self.setup.complete("192.168.1.10", self.setup.code, "secure test password")
        self.assertEqual(cm.exception.status, 429)
        self.assertIsNone(read_credentials(self.path))
        self.setup.complete("192.168.1.11", self.setup.code, "secure test password")

    def test_dismissal_is_not_reposted_every_sync(self):
        self.notices.sync("ready", "running", "missing")
        del self.poly.Notices[WEB_NOTICE]
        writes = len(self.poly.Notices.writes)
        documents = self.poly.documents
        self.notices.sync("ready", "running", "missing")
        self.assertEqual(writes, len(self.poly.Notices.writes))
        self.assertEqual(documents, self.poly.documents)
        self.assertNotIn(WEB_NOTICE, self.poly.Notices)

    def test_failed_web_start_and_cleanup(self):
        self.notices.sync("ready", "failed", "missing")
        self.assertIn("failed to start", self.poly.Notices[WEB_NOTICE])
        self.assertIsNone(self.setup.code)
        self.notices.sync("ready", "running", "missing")
        code = self.setup.code
        self.notices.close()
        self.assertNotIn(code, self.poly.doc)
        self.assertIsNone(self.setup.code)
        self.assertEqual(self.poly.Notices, {"unrelated":"other notice"})
        self.notices.sync("ready", "running", "missing")
        self.assertEqual(self.poly.Notices, {"unrelated":"other notice"})

    def test_corrupt_native_credentials_are_not_accepted(self):
        persist = self.path / "persist"
        persist.mkdir(exist_ok=True)
        (persist / "program_credentials.json").write_text('{"username":"","password":""}')
        with self.assertRaisesRegex(ValueError, "Invalid IoX credential"):
            read_program_credentials(self.path)

    def test_secret_filter(self):
        logger = logging.getLogger("test.secret.filter")
        logger.handlers.clear()
        handler = logging.NullHandler()
        logger.addHandler(handler)
        install_setup_log_filter(logger)
        install_setup_log_filter(logger)
        secret = logging.LogRecord(logger.name, logging.INFO, "", 1, "code ioxsetup-test", (), None)
        ordinary = logging.LogRecord(logger.name, logging.INFO, "", 1, "safe message", (), None)
        self.assertFalse(logger.filter(secret))
        self.assertFalse(handler.filter(secret))
        self.assertTrue(handler.filter(ordinary))
        self.assertEqual(len(handler.filters), 1)

    def test_private_route_address_and_safe_fallback(self):
        with patch("iox_logger_setup.socket.socket") as sock:
            sock.return_value.__enter__.return_value.getsockname.return_value = ("192.168.11.9", 12345)
            self.assertEqual(local_editor_url(), "https://192.168.11.9:8765/")
            sock.return_value.__enter__.return_value.getsockname.return_value = ("1.2.3.4", 12345)
            with patch("iox_logger_setup.socket.gethostname", return_value="eisy.local"):
                self.assertEqual(local_editor_url(), "https://eisy.local:8765/")
            with patch("iox_logger_setup.socket.gethostname", return_value="localhost"):
                self.assertIsNone(local_editor_url())


def load_handler_module():
    # The web/auth integration tests don't invoke IoX or require the SDK.
    sdk = ModuleType("udi_interface")
    sdk.Node = object
    sdk.LOGGER = logging.getLogger("test.iox_logger")
    sdk.Interface = lambda args: Platform()
    with patch.dict(sys.modules, {
        "udi_interface": sdk,
        "requests": ModuleType("requests"),
        "markdown2": ModuleType("markdown2"),
    }):
        return importlib.import_module("iox_logger")


class HTTPSSetupTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.module = load_handler_module()

    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.path = Path(temp.name)
        base_patch = patch.object(self.module, "AUTH_BASE", self.path)
        base_patch.start()
        self.addCleanup(base_patch.stop)
        # Serve the actual mixed HTTP/HTTPS handler using a transient local test cert.
        crt, key = self.path / "cert.pem", self.path / "key.pem"
        subprocess.run([
            "openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
            "-subj", "/CN=localhost", "-keyout", str(key), "-out", str(crt)
        ], check=True, capture_output=True, timeout=20)
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(crt, key)
        self.setup = InitialSetupCode(self.path)
        self.setup.issue()
        self.module.LoggerWebHandler.controller = SimpleNamespace(setup_code=self.setup)
        self.addCleanup(setattr, self.module.LoggerWebHandler, "controller", None)
        self.server = self.module.LoggerHTTPSServer(("127.0.0.1", 0), self.module.LoggerWebHandler, context)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.addCleanup(self.close_server)

    def close_server(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(2)

    def request(self, method, path, data=None, origin=True):
        port = self.server.server_address[1]
        conn = http.client.HTTPSConnection("127.0.0.1", port,
                                           context=ssl._create_unverified_context(), timeout=5)
        headers = {}
        if data is not None:
            headers["Content-Type"] = "application/json"
        if origin:
            headers["Origin"] = f"https://127.0.0.1:{port}"
        conn.request(method, path, json.dumps(data) if data is not None else None, headers)
        response = conn.getresponse()
        body = response.read()
        code = response.status
        cookie = response.getheader("Set-Cookie")
        conn.close()
        return code, body, cookie

    def test_setup_endpoint_requires_code_and_does_not_reset_existing_password(self):
        password = "secure test password"
        payload = {"new_password": password, "confirm_password": password}
        code, body, _ = self.request("GET", "/api/auth/status")
        self.assertEqual(code, 200)
        self.assertEqual(json.loads(body), {"configured": False})
        self.assertNotIn(self.setup.code.encode(), body)
        code, _, _ = self.request("POST", "/api/auth/setup", origin=False)
        self.assertEqual(code, 403)
        code, _, _ = self.request("POST", "/api/auth/setup", payload)
        self.assertEqual(code, 403)
        self.assertIsNone(read_credentials(self.path))
        payload["code"] = self.setup.code
        code, _, _ = self.request("POST", "/api/auth/setup", payload)
        self.assertEqual(code, 204)
        self.assertTrue(check_password(password, *read_credentials(self.path)))
        payload["new_password"] = payload["confirm_password"] = "another secure password"
        code, _, _ = self.request("POST", "/api/auth/setup", payload)
        self.assertEqual(code, 403)
        self.assertTrue(check_password(password, *read_credentials(self.path)))
        code, _, cookie = self.request("POST", "/api/auth/login", {"password": password})
        self.assertEqual(code, 204)
        self.assertIn("Secure", cookie)
        self.assertIn("HttpOnly", cookie)

    def test_expired_code_is_rejected(self):
        self.setup.expires = time.monotonic() - 1
        data = {"code": self.setup.code, "new_password": "secure test password", "confirm_password": "secure test password"}
        code, body, _ = self.request("POST", "/api/auth/setup", data)
        self.assertEqual(code, 410)
        self.assertIn(b"expired", body)
        self.assertIsNone(read_credentials(self.path))

    def test_controller_connection_grace_and_restart_warning(self):
        ctrl = self.module.Controller.__new__(self.module.Controller)
        ctrl.setup_stop = threading.Event()
        ctrl.isy_helper = SimpleNamespace(valid=True, unauthorized=False)
        ctrl._api_initialized = True
        ctrl._web_state = "running"
        ctrl._program_credential_state = "connecting"
        ctrl._event_down_since = time.monotonic()
        ctrl.logger_lock = threading.RLock()
        states = []
        ctrl.setup_notices = SimpleNamespace(sync=lambda *args: states.append(args))
        ctrl._publish_setup_notices()
        self.assertEqual(states[-1], ("ready", "running", "connecting"))
        ctrl._event_down_since -= 91
        ctrl._publish_setup_notices()
        self.assertEqual(states[-1], ("ready", "running", "not_connected"))
        ctrl.program_credentials_saved()
        ctrl._publish_setup_notices()
        self.assertEqual(states[-1], ("ready", "running", "restart"))
        ctrl.isy_helper.unauthorized = True
        ctrl._publish_setup_notices()
        self.assertEqual(states[-1][0], "denied")


if __name__ == "__main__":
    unittest.main()
