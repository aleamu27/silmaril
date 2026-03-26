import time
import httpx
from .base import BaseScanner, Finding, Severity


class UptimeScanner(BaseScanner):
    name = "uptime"

    async def run(self) -> list[Finding]:
        findings = []
        try:
            start = time.monotonic()
            async with httpx.AsyncClient(timeout=15, follow_redirects=True) as client:
                response = await client.get(f"https://{self.domain}")
            elapsed_ms = int((time.monotonic() - start) * 1000)

            status = response.status_code

            if status >= 500:
                findings.append(Finding(
                    scanner     = self.name,
                    title       = f"Server error: HTTP {status}",
                    description = f"The server returned a {status} error, indicating a server-side problem.",
                    severity    = Severity.CRITICAL,
                    evidence    = {"status_code": status, "response_time_ms": elapsed_ms},
                ))
            elif status >= 400:
                findings.append(Finding(
                    scanner     = self.name,
                    title       = f"Client error: HTTP {status}",
                    description = f"The server returned HTTP {status}.",
                    severity    = Severity.HIGH,
                    evidence    = {"status_code": status, "response_time_ms": elapsed_ms},
                ))
            elif elapsed_ms > 5000:
                findings.append(Finding(
                    scanner     = self.name,
                    title       = "Very slow response time",
                    description = f"Response took {elapsed_ms}ms. This may indicate server overload or an ongoing attack.",
                    severity    = Severity.HIGH,
                    evidence    = {"status_code": status, "response_time_ms": elapsed_ms},
                ))
            elif elapsed_ms > 3000:
                findings.append(Finding(
                    scanner     = self.name,
                    title       = "Slow response time",
                    description = f"Response took {elapsed_ms}ms. Recommended threshold is under 3000ms.",
                    severity    = Severity.MEDIUM,
                    evidence    = {"status_code": status, "response_time_ms": elapsed_ms},
                ))
            else:
                findings.append(Finding(
                    scanner     = self.name,
                    title       = "Site is up",
                    description = f"Responded with HTTP {status} in {elapsed_ms}ms.",
                    severity    = Severity.INFO,
                    evidence    = {"status_code": status, "response_time_ms": elapsed_ms},
                ))

        except httpx.ConnectError:
            findings.append(Finding(
                scanner     = self.name,
                title       = "Site is unreachable",
                description = f"Could not connect to https://{self.domain}",
                severity    = Severity.CRITICAL,
                evidence    = {"domain": self.domain},
            ))
        except httpx.TimeoutException:
            findings.append(Finding(
                scanner     = self.name,
                title       = "Request timed out",
                description = f"No response from https://{self.domain} within 15 seconds.",
                severity    = Severity.CRITICAL,
                evidence    = {"domain": self.domain},
            ))
        except Exception as e:
            findings.append(Finding(
                scanner     = self.name,
                title       = "Uptime scanner error",
                description = str(e),
                severity    = Severity.INFO,
                evidence    = {},
            ))

        return findings
