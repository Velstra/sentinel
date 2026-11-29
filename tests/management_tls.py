"""Real HTTPS listener regressions. No root, live apply, or TLS bypass required.

SENTINEL_BIN=/path/to/sentinel python3 tests/management_tls.py -v
Uses only the Python standard library, OpenSSL and the actual appliance binary.
"""
from contextlib import contextmanager
import hashlib
import os
from pathlib import Path
import signal
import socket
import ssl
import subprocess
import tempfile
import time
import unittest


class ManagementTls(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="sentinel-https-test-")
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.config = self.root / "appliance.toml"
        self.token = self.root / "api-token"
        self.cert = self.root / "web-tls/cert.pem"
        self.key = self.root / "web-tls/key.pem"
        self.config.write_text('[system]\nhostname="tls-fixture"\n[services.web]\ntls=true\n')
        self.binary = os.environ.get("SENTINEL_BIN")
        self.assertTrue(self.binary, "Set SENTINEL_BIN to the actual binary under test")

    @contextmanager
    def listener(self, address):
        with socket.socket() as probe:
            probe.bind((address, 0))
            port = probe.getsockname()[1]
        env = os.environ.copy()
        env.pop("SENTINEL_API_LISTENER_CONFIG", None)
        env["SENTINEL_API_TOKEN"] = "disposable-local-tls-regression-token"
        # API output can contain a generated token; keep it in a private fixture,
        # not an assertion message or CI log.
        with (self.root / "private-api.log").open("wb") as log:
            proc = subprocess.Popen(
                [self.binary, "api", "--no-apply", "--config", str(self.config),
                 "--token-file", str(self.token), "--listen", f"{address}:{port}"],
                env=env, stdin=subprocess.DEVNULL, stdout=log, stderr=log,
            )
            try:
                deadline = time.monotonic() + 15
                while time.monotonic() < deadline:
                    self.assertIsNone(proc.poll(), "HTTPS listener exited before readiness; private log retained until fixture cleanup")
                    try:
                        with socket.create_connection((address, port), timeout=.2):
                            break
                    except OSError:
                        time.sleep(.05)
                else:
                    self.fail("HTTPS listener was not ready within 15 seconds")
                self.proc = proc
                yield port
            finally:
                proc.terminate()
                try:
                    proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait(timeout=5)

    def https(self, address, port, ca, name=None):
        context = ssl.create_default_context(cafile=str(ca))
        with socket.create_connection((address, port), timeout=3) as raw:
            with context.wrap_socket(raw, server_hostname=name or address) as tls:
                tls.sendall(b"GET /api/v1/health HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
                response = b""
                while True:
                    part = tls.recv(65536)
                    if not part:
                        break
                    response += part
                    self.assertLess(len(response), 1048576)
        self.assertIn(b"200 OK", response.split(b"\r\n", 1)[0])
        self.assertIn(b"ok", response)

    def identity(self):
        public_pem = subprocess.run(
            ["openssl", "x509", "-in", str(self.cert), "-pubkey", "-noout"],
            capture_output=True, check=True,
        ).stdout
        public_der = subprocess.run(
            ["openssl", "pkey", "-pubin", "-outform", "DER"], input=public_pem,
            capture_output=True, check=True,
        ).stdout
        return self.key.read_bytes(), hashlib.sha256(public_der).digest()

    def test_rebind_renews_real_https_identity_without_rotating_the_pin(self):
        with self.listener("127.0.0.1") as port:
            self.https("127.0.0.1", port, self.cert)
        identity = self.identity()
        original_cert = self.cert.read_bytes()
        with self.listener("127.0.0.2") as port:
            self.https("127.0.0.2", port, self.cert)
            self.https("127.0.0.2", port, self.cert, "localhost")
            with self.assertRaises(ssl.SSLCertVerificationError):
                self.https("127.0.0.2", port, self.cert, "127.0.0.3")
            self.assertEqual(self.identity(), identity)
            self.assertNotEqual(self.cert.read_bytes(), original_cert)
        renewed = self.cert.read_bytes()
        with self.listener("127.0.0.2") as port:
            self.https("127.0.0.2", port, self.cert)
            self.assertEqual(self.cert.read_bytes(), renewed)
            self.assertEqual(self.identity(), identity)
        self.assertEqual(self.key.stat().st_mode & 0o777, 0o600)

    def served(self, address, port):
        """The certificate the listener presents right now, as PEM."""
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
        with socket.create_connection((address, port), timeout=3) as raw:
            with context.wrap_socket(raw, server_hostname=address) as tls:
                return ssl.DER_cert_to_PEM_cert(tls.getpeercert(binary_form=True)).encode()

    def openssl(self, *args, data=None):
        return subprocess.run(["openssl", *args], input=data, capture_output=True)

    def lifetime_fits(self, pem, days):
        """Whether the certificate expires within `days` from now."""
        return self.openssl("x509", "-noout", "-checkend", str(days * 86400), data=pem).returncode != 0

    def pin(self, pem):
        public = self.openssl("x509", "-pubkey", "-noout", data=pem).stdout
        der = self.openssl("pkey", "-pubin", "-outform", "DER", data=public).stdout
        return hashlib.sha256(der).digest()

    def test_served_identity_is_p256_and_browser_acceptable(self):
        # ERR_CERT_VALIDITY_TOO_LONG past 398 days; RSA-2048 is no longer the default.
        with self.listener("127.0.0.1") as port:
            pem = self.served("127.0.0.1", port)
        text = self.openssl("x509", "-noout", "-text", data=pem).stdout.decode()
        self.assertIn("id-ecPublicKey", text)
        self.assertTrue("prime256v1" in text or "P-256" in text, text)
        self.assertTrue(self.lifetime_fits(pem, 397))

    def test_ten_year_rsa_identity_from_1_0_0_is_reissued_with_its_pin(self):
        self.key.parent.mkdir(mode=0o700)
        made = self.openssl("req", "-x509", "-sha256", "-days", "3650", "-newkey", "rsa:2048",
                            "-nodes", "-keyout", str(self.key), "-out", str(self.cert),
                            "-subj", "/CN=tls-fixture",
                            "-addext", "subjectAltName=DNS:tls-fixture,DNS:localhost,IP:127.0.0.1")
        self.assertEqual(made.returncode, 0, made.stderr)
        self.key.chmod(0o600)
        key, pin = self.identity()
        with self.listener("127.0.0.1") as port:
            pem = self.served("127.0.0.1", port)
        self.assertTrue(self.lifetime_fits(pem, 397), "the ten-year certificate is still served")
        self.assertEqual(self.pin(pem), pin)
        self.assertEqual(self.identity(), (key, pin))

    def test_running_listener_rotates_an_expiring_certificate_on_reload(self):
        # A box that is never restarted must still renew before expiry: the
        # unit's reload (and the daily timer behind it) renew in place.
        with self.listener("127.0.0.1") as port:
            first = self.served("127.0.0.1", port)
            key, pin = self.identity()
            expiring = self.openssl("req", "-x509", "-key", str(self.key), "-days", "1",
                                    "-subj", "/CN=tls-fixture", "-out", str(self.cert),
                                    "-addext", "subjectAltName=DNS:tls-fixture,DNS:localhost,IP:127.0.0.1")
            self.assertEqual(expiring.returncode, 0, expiring.stderr)
            self.assertEqual(self.served("127.0.0.1", port), first, "served from memory until reloaded")
            self.proc.send_signal(signal.SIGHUP)
            deadline = time.monotonic() + 15
            while time.monotonic() < deadline:
                self.assertIsNone(self.proc.poll(), "a reload must not end the listener")
                current = self.served("127.0.0.1", port)
                if current != first:
                    break
                time.sleep(.1)
            else:
                self.fail("the running listener never presented a renewed certificate")
            self.assertTrue(self.lifetime_fits(current, 397))
            self.assertFalse(self.lifetime_fits(current, 30), "it serves the expiring one")
            self.assertEqual(self.pin(current), pin)
            self.assertEqual(self.identity(), (key, pin))
            self.https("127.0.0.1", port, self.cert)

    def renew(self):
        env = os.environ.copy()
        env.pop("SENTINEL_API_LISTENER_CONFIG", None)
        return subprocess.run(
            [self.binary, "api", "--renew-tls", "--listen", "127.0.0.1:8080",
             "--config", str(self.config), "--token-file", str(self.token)],
            env=env, stdin=subprocess.DEVNULL, capture_output=True,
        )

    def test_reload_renews_the_files_and_reports_failure(self):
        # The unit's ExecReload: renew as a start would, and fail the reload
        # when that fails, rather than signalling into a listener and hoping.
        with self.listener("127.0.0.1") as port:
            self.served("127.0.0.1", port)
        key, pin = self.identity()
        expiring = self.openssl("req", "-x509", "-key", str(self.key), "-days", "1",
                                "-subj", "/CN=tls-fixture", "-out", str(self.cert),
                                "-addext", "subjectAltName=DNS:tls-fixture,DNS:localhost,IP:127.0.0.1")
        self.assertEqual(expiring.returncode, 0, expiring.stderr)
        renewed = self.renew()
        self.assertEqual(renewed.returncode, 0, renewed.stderr)
        self.assertFalse(self.lifetime_fits(self.cert.read_bytes(), 30), "still the expiring one")
        self.assertTrue(self.lifetime_fits(self.cert.read_bytes(), 397))
        self.assertEqual(self.identity(), (key, pin))
        # A lost key is never replaced by a new identity: the reload fails.
        self.key.unlink()
        failed = self.renew()
        self.assertNotEqual(failed.returncode, 0)
        self.assertFalse(self.key.exists())

    def test_explicit_operator_certificate_is_never_renewed_or_replaced(self):
        # Create the automatic identity first, then explicitly select a separate
        # operator certificate which does NOT cover the next bind address.
        with self.listener("127.0.0.1") as port:
            self.https("127.0.0.1", port, self.cert)
        auto = (self.cert.read_bytes(), self.key.read_bytes())
        cert, key = self.root / "operator.pem", self.root / "operator-key.pem"
        subprocess.run(
            ["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
             "-subj", "/CN=operator", "-addext", "subjectAltName=IP:127.0.0.1",
             "-out", str(cert), "-keyout", str(key)],
            capture_output=True, check=True,
        )
        operator = (cert.read_bytes(), key.read_bytes())
        self.config.write_text('[system]\nhostname="tls-fixture"\n[services.web]\ntls=true\n'
                               f'tls-cert="{cert}"\ntls-key="{key}"\n')
        with self.listener("127.0.0.1") as port:
            self.https("127.0.0.1", port, cert)
        with self.listener("127.0.0.2") as port:
            with self.assertRaises(ssl.SSLCertVerificationError):
                self.https("127.0.0.2", port, cert)
            # Verify trust AND the declared operator name on the same listener.
            self.https("127.0.0.2", port, cert, "127.0.0.1")
        self.assertEqual((cert.read_bytes(), key.read_bytes()), operator)
        self.assertEqual((self.cert.read_bytes(), self.key.read_bytes()), auto)


if __name__ == "__main__":
    unittest.main()
