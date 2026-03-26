import httpx
from .base import BaseScanner, Finding, Severity


REQUIRED_HEADERS = {
    "content-security-policy": (
        Severity.HIGH,
        "Missing Content-Security-Policy",
        "CSP prevents cross-site scripting (XSS) attacks by controlling which resources the browser is allowed to load.",
    ),
    "strict-transport-security": (
        Severity.HIGH,
        "Missing Strict-Transport-Security (HSTS)",
        "HSTS forces browsers to use HTTPS, preventing SSL stripping attacks.",
    ),
    "x-frame-options": (
        Severity.MEDIUM,
        "Missing X-Frame-Options",
        "Without this header, the site can be embedded in an iframe, enabling clickjacking attacks.",
    ),
    "x-content-type-options": (
        Severity.MEDIUM,
        "Missing X-Content-Type-Options",
        "Without 'nosniff', browsers may interpret files as a different MIME type, enabling attacks.",
    ),
    "permissions-policy": (
        Severity.LOW,
        "Missing Permissions-Policy",
        "This header controls which browser features (camera, microphone, GPS) the page can access.",
    ),
    "referrer-policy": (
        Severity.LOW,
        "Missing Referrer-Policy",
        "Without this header, sensitive URL information may be leaked to third parties.",
    ),
}

INSECURE_VALUES = {
    "x-content-type-options": (
        lambda v: v.lower() != "nosniff",
        Severity.MEDIUM,
        "X-Content-Type-Options should be 'nosniff'",
    ),
}


class HeaderScanner(BaseScanner):
    name = "headers"

    async def run(self) -> list[Finding]:
        findings = []
        try:
            async with httpx.AsyncClient(timeout=15, follow_redirects=True) as client:
                response = await client.get(f"https://{self.domain}")
                headers = {k.lower(): v for k, v in response.headers.items()}

                for header, (severity, title, description) in REQUIRED_HEADERS.items():
                    if header not in headers:
                        findings.append(Finding(
                            scanner     = self.name,
                            title       = title,
                            description = description,
                            severity    = severity,
                            evidence    = {"header": header, "status_code": response.status_code},
                        ))

                for header, (check_fn, severity, title) in INSECURE_VALUES.items():
                    if header in headers and check_fn(headers[header]):
                        findings.append(Finding(
                            scanner     = self.name,
                            title       = title,
                            description = f"Header '{header}' has insecure value: {headers[header]}",
                            severity    = severity,
                            evidence    = {"header": header, "value": headers[header]},
                        ))

        except httpx.ConnectError:
            findings.append(Finding(
                scanner     = self.name,
                title       = "Could not connect to host",
                description = f"Unable to establish connection to https://{self.domain}",
                severity    = Severity.CRITICAL,
                evidence    = {"domain": self.domain},
            ))
        except Exception as e:
            findings.append(Finding(
                scanner     = self.name,
                title       = "Scanner error",
                description = str(e),
                severity    = Severity.INFO,
                evidence    = {},
            ))

        return findings
