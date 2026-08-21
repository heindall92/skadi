"""Application-wide constants."""

from __future__ import annotations

DEFAULT_COMMAND_TIMEOUT = 30
DEFAULT_HTTP_TIMEOUT = 20
NVD_API_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
NVD_USER_AGENT = "skadi-vulnerability-scanner/0.1"
MAX_NVD_LIVE_QUERIES = 15
NVD_CACHE_TTL_SECONDS = 60 * 60 * 24

SEVERITY_RANK = {
    "CRITICAL": 50,
    "HIGH": 40,
    "MEDIUM": 30,
    "LOW": 20,
    "UNKNOWN": 10,
}
