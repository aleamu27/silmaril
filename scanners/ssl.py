import ssl
import socket
from datetime import datetime, timezone
from cryptography import x509
from cryptography.hazmat.backends import default_backend
from .base import BaseScanner, Finding, Severity


class SSLScanner(BaseScanner):
    name = "ssl"

    async def run(self) -> list[Finding]:
        findings = []
        try:
            context = ssl.create_default_context()
            conn = context.wrap_socket(
                socket.socket(socket.AF_INET),
                server_hostname=self.domain,
            )
            conn.settimeout(10)
            conn.connect((self.domain, 443))

            cert_der  = conn.getpeercert(binary_form=True)
            tls_ver   = conn.version()
            conn.close()

            cert = x509.load_der_x509_certificate(cert_der, default_backend())
            now  = datetime.now(timezone.utc)

            # Expiry check
            expires_in = (cert.not_valid_after_utc - now).days
            if expires_in < 0:
                findings.append(Finding(
                    scanner     = self.name,
                    title       = "SSL certificate has expired",
                    description = f"Certificate expired {abs(expires_in)} days ago.",
                    severity    = Severity.CRITICAL,
                    evidence    = {"expires_in_days": expires_in},
                ))
            elif expires_in < 14:
                findings.append(Finding(
                    scanner     = self.name,
                    title       = "SSL certificate expires very soon",
                    description = f"Certificate expires in {expires_in} days.",
                    severity    = Severity.HIGH,
                    evidence    = {"expires_in_days": expires_in},
                ))
            elif expires_in < 30:
                findings.append(Finding(
                    scanner     = self.name,
                    title       = "SSL certificate expires soon",
                    description = f"Certificate expires in {expires_in} days.",
                    severity    = Severity.MEDIUM,
                    evidence    = {"expires_in_days": expires_in},
                ))

            # TLS version check
            if tls_ver in ("TLSv1", "TLSv1.1"):
                findings.append(Finding(
                    scanner     = self.name,
                    title       = f"Outdated TLS version: {tls_ver}",
                    description = f"TLS {tls_ver} is deprecated and vulnerable. Upgrade to TLS 1.2 or 1.3.",
                    severity    = Severity.HIGH,
                    evidence    = {"tls_version": tls_ver},
                ))

            if not findings:
                findings.append(Finding(
                    scanner     = self.name,
                    title       = "SSL certificate is valid",
                    description = f"Certificate valid for {expires_in} more days. TLS version: {tls_ver}",
                    severity    = Severity.INFO,
                    evidence    = {"expires_in_days": expires_in, "tls_version": tls_ver},
                ))

        except ssl.SSLCertVerificationError as e:
            findings.append(Finding(
                scanner     = self.name,
                title       = "SSL certificate verification failed",
                description = str(e),
                severity    = Severity.CRITICAL,
                evidence    = {},
            ))
        except ConnectionRefusedError:
            findings.append(Finding(
                scanner     = self.name,
                title       = "HTTPS not available",
                description = f"Port 443 is not open on {self.domain}",
                severity    = Severity.HIGH,
                evidence    = {},
            ))
        except Exception as e:
            findings.append(Finding(
                scanner     = self.name,
                title       = "SSL scanner error",
                description = str(e),
                severity    = Severity.INFO,
                evidence    = {},
            ))

        return findings
