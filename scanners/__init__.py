from .base import BaseScanner, Finding, Severity
from .headers import HeaderScanner
from .ssl import SSLScanner
from .endpoints import EndpointScanner
from .dns import DNSScanner
from .uptime import UptimeScanner

SCANNER_MAP = {
    "headers":   HeaderScanner,
    "ssl":       SSLScanner,
    "endpoints": EndpointScanner,
    "dns":       DNSScanner,
    "uptime":    UptimeScanner,
}

__all__ = [
    "BaseScanner", "Finding", "Severity",
    "HeaderScanner", "SSLScanner", "EndpointScanner", "DNSScanner", "UptimeScanner",
    "SCANNER_MAP",
]
