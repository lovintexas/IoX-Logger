"""First-run guidance shown only in the authenticated plugin manager."""
import html
import hmac
import ipaddress
import logging
import re
import secrets
import socket
import threading
import time

from iox_logger_auth import create_initial_password, read_credentials

PORT = 8765
SETUP_SECONDS = 900
WEB_NOTICE = "ioxlogger_web_setup"
ACCESS_NOTICE = "ioxlogger_iox_access"
CREDENTIALS_NOTICE = "ioxlogger_native_credentials"
_UNSET = object()
_LAN_NETWORKS = tuple(ipaddress.ip_network(n) for n in
                      ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"))


def local_editor_url(port=PORT):
    """Use the private IPv4 address of the preferred route, or a safe hostname."""
    if type(port) is not int or not 1 <= port <= 65535:
        raise ValueError("Invalid editor port")
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.connect(("192.0.2.1", 9))
            address = ipaddress.ip_address(sock.getsockname()[0])
        if any(address in network for network in _LAN_NETWORKS):
            return f"https://{address}:{port}/"
    except (OSError, ValueError):
        pass
    try:
        hostname = socket.gethostname().rstrip(".")
    except OSError:
        return None
    if (hostname and hostname.casefold() != "localhost"
            and not hostname.casefold().endswith(".localhost")
            and len(hostname) <= 253
            and not re.fullmatch(r"[0-9.]+", hostname)
            and all(re.fullmatch(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?", label)
                    for label in hostname.split("."))):
        return f"https://{hostname}:{port}/"
    return None


class SetupCodeError(ValueError):
    def __init__(self, message, status=403):
        super().__init__(message)
        self.status = status


class InitialSetupCode:
    """In-memory, single-use first-time setup code; existing passwords unchanged."""
    def __init__(self, base_dir):
        self.base_dir = base_dir
        self.lock = threading.RLock()
        self.code = None
        self.expires = 0
        self.issued = False
        self.failures = {}

    def issue(self):
        with self.lock:
            if self.issued:
                return
            if read_credentials(self.base_dir) is not None:
                self.issued = True
                return
            self.issued = True
            self.code = "ioxsetup-" + secrets.token_urlsafe(18)
            self.expires = time.monotonic() + SETUP_SECONDS

    def invalidate(self):
        with self.lock:
            self.code = None
            self.expires = 0
            self.failures.clear()

    def status(self):
        with self.lock:
            if read_credentials(self.base_dir) is not None:
                self.invalidate()
                return "configured", None
            if self.code is not None and time.monotonic() < self.expires:
                return "active", self.code
            self.invalidate()
            return "expired", None

    def complete(self, ip, supplied, password):
        with self.lock:
            state, code = self.status()
            if state == "configured":
                raise SetupCodeError("A web password already exists. Sign in instead.")
            if state != "active":
                raise SetupCodeError("Setup code expired. Restart the plugin for a new code.", 410)
            now = time.monotonic()
            self.failures = {k: v for k, v in self.failures.items()
                             if now - v[0] < 300}
            if (self.failures.get(ip, (now, 0))[1] >= 5
                    or sum(v[1] for v in self.failures.values()) >= 40):
                raise SetupCodeError("Too many attempts. Try again in five minutes.", 429)
            if (not isinstance(supplied, str) or len(supplied) > 128
                    or not hmac.compare_digest(supplied.encode(), code.encode())):
                first, count = self.failures.get(ip, (now, 0))
                self.failures[ip] = (first, count + 1)
                raise SetupCodeError("Incorrect setup code. Copy it from the plugin Overview.")
            create_initial_password(self.base_dir, password)
            self.invalidate()


class SetupSecretFilter(logging.Filter):
    def filter(self, record):
        # SDK debug messages can contain the HTML of a platform notice.
        return "ioxsetup-" not in record.getMessage().casefold()


def install_setup_log_filter(logger):
    for target in (logger, *logger.handlers):
        if not any(isinstance(f, SetupSecretFilter) for f in target.filters):
            target.addFilter(SetupSecretFilter())


class LoggerSetupNotices:
    """Publish actionable state changes, never permanent credentials."""
    def __init__(self, poly, setup, help_html, logger=None, *, editor_url=None):
        self.poly = poly
        self.setup = setup
        self.help_html = help_html
        self.logger = logger or logging.getLogger(__name__)
        self.editor_url = editor_url
        self._notices = {key: _UNSET for key in (WEB_NOTICE, ACCESS_NOTICE, CREDENTIALS_NOTICE)}
        self._document = _UNSET
        self.lock = threading.RLock()
        self.closed = False

    def _notice(self, key, message):
        if self._notices[key] == message:
            return
        try:
            notices = self.poly.Notices
            if message is not None:
                notices[key] = message
            elif key in notices.keys():
                notices.delete(key)
        except Exception as exc:
            self.logger.warning("Setup notice update failed (%s)", type(exc).__name__)
            return
        self._notices[key] = message

    def _link(self):
        if not self.editor_url:
            return f"HTTPS port {PORT} on the device running this plugin"
        url = html.escape(self.editor_url, quote=True)
        return f'<a href="{url}" target="_blank" rel="noopener noreferrer">{url}</a>'

    def _document_update(self, extra):
        document = extra + self.help_html
        if document == self._document:
            return
        try:
            self.poly.setCustomParamsDoc(document)
        except Exception as exc:
            self.logger.warning("Configuration help update failed (%s)", type(exc).__name__)
            return
        self._document = document

    def sync(self, api_state, web_state, credential_state):
        with self.lock:
            if self.closed:
                return
            install_setup_log_filter(self.logger)
            link = self._link()
            # No one-time code until the editor really is listening.
            try:
                if web_state == "running":
                    self.setup.issue()
                else:
                    self.setup.invalidate()
                password_state, code = self.setup.status()
            except (ValueError, TypeError, OSError):
                self.setup.invalidate()
                password_state, code = "invalid", None
            access_message = {
                "denied": (
                    "IoX API access is not authorized. Open this plugin's Configuration page, "
                    "enable Allow Unrestricted ISY Access by Node Server, and restart IoX Logger. "
                    "Node logging and the editor require this permission."
                ),
                "unavailable": (
                    "IoX connection information is unavailable. Check the plugin's Configuration "
                    "page and IoX connection, then restart IoX Logger."
                ),
                "restart": (
                    "IoX access is now available. Restart IoX Logger to initialize the editor and logging."
                ),
            }.get(api_state)
            self._notice(ACCESS_NOTICE, access_message)

            if web_state == "failed":
                web_message = "IoX Logger HTTPS editor failed to start. Check the plugin log and port 8765, then restart."
            elif web_state != "running":
                web_message = None
            elif password_state == "invalid":
                web_message = "IoX Logger web credential file cannot be read. Check the plugin log or restore the credential file. The password has not been reset."
            elif password_state == "active":
                web_message = (
                    "Create your IoX Logger web password at " + link
                    + ". One-time setup code: " + html.escape(code)
                    + ". Expires after 15 minutes. Use a trusted local network."
                )
            elif password_state == "expired":
                web_message = (
                    "IoX Logger web setup code expired. Restart this plugin to obtain a fresh code, "
                    "then create your web password at " + link + "."
                )
            else:
                web_message = None
            self._notice(WEB_NOTICE, web_message)

            credential_message = None
            if web_state == "running":
                if credential_state in ("missing", "invalid"):
                    prefix = ("Local IoX username and password are not configured."
                              if credential_state == "missing"
                              else "The saved local IoX credentials cannot be read.")
                    credential_message = (
                        prefix + " Sign in to the editor at " + link
                        + ", open Program Monitor, enter your local IoX username/password "
                        "(not Portal credentials), save, and restart IoX Logger. "
                        "Real-time events and configuration change tracking are unavailable until connected."
                    )
                elif credential_state == "restart":
                    credential_message = (
                        "Local IoX credentials were saved. Restart IoX Logger to apply them "
                        "and verify the real-time event connection."
                    )
                elif credential_state == "not_connected":
                    credential_message = (
                        "The IoX real-time event subscription is not connected. "
                        "Check the local IoX username/password in Program Monitor at " + link
                        + " and restart if credentials changed. On Change logging uses polling; "
                        "program executions and event-based configuration changes may be missed."
                    )
            self._notice(CREDENTIALS_NOTICE, credential_message)

            extra = "<h2>Setup status</h2>"
            if access_message:
                extra += "<p>" + access_message + "</p>"
            if web_state == "running":
                extra += "<p>Open the HTTPS editor: " + link + ".</p>"
                if password_state == "configured":
                    extra += "<p>Web password is configured. Sign in as admin.</p>"
                elif password_state == "active":
                    extra += "<p>Enter the one-time setup code shown on the plugin Overview (valid for 15 minutes).</p>"
                    extra += "<p><strong><code>" + html.escape(code) + "</code></strong></p>"
                elif web_message:
                    extra += "<p>" + web_message + "</p>"
            else:
                extra += "<p>The editor is not running. Resolve the setup warning and restart. Editor address: " + link + ".</p>"
            if credential_message:
                extra += "<p>" + credential_message + "</p>"
            elif credential_state == "connected":
                extra += "<p>Local IoX event subscription is connected.</p>"
            self._document_update(extra)

    def close(self):
        with self.lock:
            if self.closed:
                return
            self.closed = True
            self.setup.invalidate()
            for key in self._notices:
                self._notice(key, None)
            self._document_update("<p>IoX Logger is stopped. Start it to open the HTTPS editor at " + self._link() + ".</p>")
