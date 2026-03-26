import httpx
from .base import BaseScanner, Finding, Severity


SENSITIVE_PATHS = [
    ("/.git/config",       Severity.CRITICAL, "Exposed Git config — source code may be accessible"),
    ("/.git/HEAD",         Severity.CRITICAL, "Exposed Git HEAD — source code may be accessible"),
    ("/.env",              Severity.CRITICAL, "Exposed .env file — API keys and secrets may be accessible"),
    ("/.env.local",        Severity.CRITICAL, "Exposed .env.local file"),
    ("/.env.production",   Severity.CRITICAL, "Exposed .env.production file"),
    ("/api/admin",         Severity.HIGH,     "Exposed admin API endpoint"),
    ("/api/config",        Severity.HIGH,     "Exposed config API endpoint"),
    ("/actuator",          Severity.HIGH,     "Exposed Spring Boot actuator"),
    ("/actuator/env",      Severity.CRITICAL, "Exposed Spring Boot actuator/env — environment variables accessible"),
    ("/debug",             Severity.HIGH,     "Exposed debug endpoint"),
    ("/server-status",     Severity.MEDIUM,   "Exposed server status page"),
    ("/phpinfo.php",       Severity.HIGH,     "Exposed PHP info page — server configuration disclosed"),
    ("/wp-config.php.bak", Severity.CRITICAL, "Exposed WordPress config backup"),
    ("/backup.zip",        Severity.HIGH,     "Potential backup file exposed"),
    ("/database.sql",      Severity.CRITICAL, "Potential database dump exposed"),
    ("/admin",             Severity.MEDIUM,   "Admin panel accessible"),
    ("/graphql",           Severity.LOW,      "GraphQL endpoint exposed — verify introspection is disabled"),
]


class EndpointScanner(BaseScanner):
    name = "endpoints"

    async def run(self) -> list[Finding]:
        findings = []
        try:
            async with httpx.AsyncClient(
                timeout=10,
                follow_redirects=False,
            ) as client:
                for path, severity, description in SENSITIVE_PATHS:
                    url = f"https://{self.domain}{path}"
                    try:
                        response = await client.get(url)
                        if response.status_code == 200:
                            findings.append(Finding(
                                scanner     = self.name,
                                title       = f"Exposed: {path}",
                                description = description,
                                severity    = severity,
                                evidence    = {
                                    "path":        path,
                                    "status_code": response.status_code,
                                    "url":         url,
                                },
                            ))
                        elif response.status_code == 403:
                            # 403 confirms path exists even if blocked
                            if severity in (Severity.CRITICAL, Severity.HIGH):
                                findings.append(Finding(
                                    scanner     = self.name,
                                    title       = f"Path exists (403): {path}",
                                    description = f"{description} (returns 403 — path exists but is access-controlled)",
                                    severity    = Severity.LOW,
                                    evidence    = {
                                        "path":        path,
                                        "status_code": 403,
                                    },
                                ))
                    except httpx.ConnectError:
                        break  # Host unreachable, stop scanning
                    except Exception:
                        continue

        except Exception as e:
            findings.append(Finding(
                scanner     = self.name,
                title       = "Endpoint scanner error",
                description = str(e),
                severity    = Severity.INFO,
                evidence    = {},
            ))

        return findings
