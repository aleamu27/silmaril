import dns.resolver
import dns.exception
from .base import BaseScanner, Finding, Severity


DKIM_SELECTORS = ["default", "google", "mail", "k1", "s1", "s2", "dkim", "selector1", "selector2"]


class DNSScanner(BaseScanner):
    name = "dns"

    async def run(self) -> list[Finding]:
        findings = []
        resolver = dns.resolver.Resolver()
        resolver.timeout = 5
        resolver.lifetime = 5

        # SPF check
        findings.extend(await self._check_spf(resolver))

        # DMARC check
        findings.extend(await self._check_dmarc(resolver))

        # DKIM check
        findings.extend(await self._check_dkim(resolver))

        return findings

    async def _check_spf(self, resolver) -> list[Finding]:
        findings = []
        try:
            answers = resolver.resolve(self.domain, "TXT")
            spf_records = [
                r.to_text().strip('"')
                for r in answers
                if "v=spf1" in r.to_text()
            ]

            if not spf_records:
                findings.append(Finding(
                    scanner     = self.name,
                    title       = "Missing SPF record",
                    description = "No SPF record found. Anyone can send email pretending to be from your domain.",
                    severity    = Severity.HIGH,
                    evidence    = {"domain": self.domain},
                ))
            else:
                spf = spf_records[0]
                if "~all" in spf:
                    findings.append(Finding(
                        scanner     = self.name,
                        title       = "SPF uses soft fail (~all)",
                        description = "SPF is set to soft fail (~all). Use -all for hard fail to fully prevent spoofing.",
                        severity    = Severity.MEDIUM,
                        evidence    = {"spf_record": spf},
                    ))
                elif "+all" in spf:
                    findings.append(Finding(
                        scanner     = self.name,
                        title       = "SPF allows all senders (+all)",
                        description = "SPF is configured to allow all senders — this is dangerously permissive.",
                        severity    = Severity.CRITICAL,
                        evidence    = {"spf_record": spf},
                    ))
                else:
                    findings.append(Finding(
                        scanner     = self.name,
                        title       = "SPF record present",
                        description = f"SPF record found with hard fail policy.",
                        severity    = Severity.INFO,
                        evidence    = {"spf_record": spf},
                    ))

        except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
            findings.append(Finding(
                scanner     = self.name,
                title       = "Missing SPF record",
                description = "No SPF record found.",
                severity    = Severity.HIGH,
                evidence    = {"domain": self.domain},
            ))
        except Exception as e:
            findings.append(Finding(
                scanner     = self.name,
                title       = "SPF check error",
                description = str(e),
                severity    = Severity.INFO,
                evidence    = {},
            ))

        return findings

    async def _check_dmarc(self, resolver) -> list[Finding]:
        findings = []
        try:
            answers = resolver.resolve(f"_dmarc.{self.domain}", "TXT")
            dmarc_records = [r.to_text().strip('"') for r in answers]

            if not dmarc_records:
                raise dns.resolver.NoAnswer

            dmarc = dmarc_records[0]
            if "p=none" in dmarc:
                findings.append(Finding(
                    scanner     = self.name,
                    title       = "DMARC policy is 'none' (monitoring only)",
                    description = "DMARC is set to p=none which only monitors but does not reject or quarantine spoofed emails.",
                    severity    = Severity.MEDIUM,
                    evidence    = {"dmarc_record": dmarc},
                ))
            elif "p=quarantine" in dmarc:
                findings.append(Finding(
                    scanner     = self.name,
                    title       = "DMARC policy is 'quarantine'",
                    description = "DMARC quarantine is active. Consider upgrading to p=reject for full protection.",
                    severity    = Severity.INFO,
                    evidence    = {"dmarc_record": dmarc},
                ))
            elif "p=reject" in dmarc:
                findings.append(Finding(
                    scanner     = self.name,
                    title       = "DMARC policy is 'reject' (optimal)",
                    description = "DMARC is fully configured with reject policy.",
                    severity    = Severity.INFO,
                    evidence    = {"dmarc_record": dmarc},
                ))

        except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
            findings.append(Finding(
                scanner     = self.name,
                title       = "Missing DMARC record",
                description = "No DMARC record found at _dmarc." + self.domain + ". Email spoofing is not prevented.",
                severity    = Severity.HIGH,
                evidence    = {"domain": self.domain},
            ))
        except Exception as e:
            findings.append(Finding(
                scanner     = self.name,
                title       = "DMARC check error",
                description = str(e),
                severity    = Severity.INFO,
                evidence    = {},
            ))

        return findings

    async def _check_dkim(self, resolver) -> list[Finding]:
        findings = []
        found = False

        for selector in DKIM_SELECTORS:
            try:
                resolver.resolve(f"{selector}._domainkey.{self.domain}", "TXT")
                findings.append(Finding(
                    scanner     = self.name,
                    title       = f"DKIM record found (selector: {selector})",
                    description = f"DKIM is configured with selector '{selector}'.",
                    severity    = Severity.INFO,
                    evidence    = {"selector": selector},
                ))
                found = True
                break
            except Exception:
                continue

        if not found:
            findings.append(Finding(
                scanner     = self.name,
                title       = "No DKIM record found",
                description = "Could not find a DKIM record for common selectors. Email integrity cannot be verified.",
                severity    = Severity.MEDIUM,
                evidence    = {"selectors_tried": DKIM_SELECTORS},
            ))

        return findings
