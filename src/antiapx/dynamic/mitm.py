"""B deep-forensics path: MITM proxy for decrypting app traffic (design §5.7 / #10).

Starts a headless ``mitmdump`` on the host, routes the emulator's traffic
through it, and installs mitmproxy's CA so HTTPS is decrypted — surfacing the
TLS 1.3 / plaintext C2 traffic that passive capture cannot see. SSL pinning
(which rejects the MITM cert) still needs objection/Frida unpinning on top.
"""

from __future__ import annotations

import logging
import subprocess
import tempfile
import time
from pathlib import Path

logger = logging.getLogger(__name__)


class MitmProxy:
    """Manage a headless mitmproxy instance and the device proxy/CA setup."""

    def __init__(
        self,
        *,
        port: int = 8080,
        host: str = "10.0.2.2",  # the host's loopback alias as seen from inside an AVD
        flow_file: Path | None = None,
        mitmdump: str = "mitmdump",
        cert_pem: Path | None = None,
    ) -> None:
        self.port = port
        self.host = host
        self.flow_file = flow_file or (Path(tempfile.mkdtemp(prefix="antiapx-mitm-")) / "flows.mitm")
        self.mitmdump = mitmdump
        self.cert_pem = cert_pem or Path.home() / ".mitmproxy" / "mitmproxy-ca-cert.pem"
        self._proc: subprocess.Popen | None = None

    def start(self) -> None:
        cmd = [
            self.mitmdump, "-p", str(self.port),
            "-w", str(self.flow_file),
            "--set", "block_global=false",
            "--ssl-insecure",
        ]
        self._proc = subprocess.Popen(
            cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
        # give mitmdump a moment to bind the port and (first run) generate its CA.
        time.sleep(3)

    def set_proxy(self, adb: str) -> None:
        subprocess.run(
            [adb, "shell", "settings", "put", "global", "http_proxy", f"{self.host}:{self.port}"],
            capture_output=True, text=True, timeout=30, check=False,
        )

    def clear_proxy(self, adb: str) -> None:
        subprocess.run(
            [adb, "shell", "settings", "put", "global", "http_proxy", ":0"],
            capture_output=True, text=True, timeout=30, check=False,
        )

    def install_ca(self, adb: str) -> bool:
        """Install mitmproxy's CA into the device's system trust store.

        Requires a rootable AVD (``adb root`` + ``remount``). Returns True on
        success, False if the CA cert is missing or the device isn't rootable.
        """
        if not self.cert_pem.exists():
            logger.warning("mitmproxy CA not found at %s", self.cert_pem)
            return False
        try:
            der_path = self.cert_pem.with_suffix(".der")
            subprocess.run(
                ["openssl", "x509", "-inform", "PEM", "-outform", "DER",
                 "-in", str(self.cert_pem), "-out", str(der_path)],
                capture_output=True, text=True, check=True, timeout=60,
            )
            hash_out = subprocess.run(
                ["openssl", "x509", "-inform", "PEM", "-subject_hash_old", "-in", str(self.cert_pem)],
                capture_output=True, text=True, check=True, timeout=60,
            )
            name = hash_out.stdout.strip()
            if not name:
                return False
            subprocess.run([adb, "root"], capture_output=True, text=True, timeout=60, check=False)
            subprocess.run([adb, "remount"], capture_output=True, text=True, timeout=60, check=False)
            subprocess.run(
                [adb, "push", str(der_path), f"/system/etc/security/cacerts/{name}.0"],
                capture_output=True, text=True, timeout=60, check=False,
            )
            subprocess.run(
                [adb, "shell", "chmod", "644", f"/system/etc/security/cacerts/{name}.0"],
                capture_output=True, text=True, timeout=60, check=False,
            )
        except Exception as exc:
            logger.warning("MITM CA install failed: %s", exc)
            return False
        return True

    def stop(self) -> None:
        if self._proc is not None:
            try:
                self._proc.terminate()
                self._proc.wait(timeout=10)
            except Exception:
                try:
                    self._proc.kill()
                except Exception:
                    pass
            self._proc = None

    @property
    def flows(self) -> Path:
        return self.flow_file
