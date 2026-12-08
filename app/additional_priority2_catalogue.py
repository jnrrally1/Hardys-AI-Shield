"""Proposed Priority 2 catalogue metadata; no runtime detectors are implemented here."""

from types import MappingProxyType

PRIORITY2_RULES = {
    "WEB-001": ("SQL injection indicator", "Requests containing synthetic SQL-injection pattern indicators", "web"),
    "WEB-002": ("Cross-site scripting indicator", "Requests containing synthetic cross-site-scripting pattern indicators", "web"),
    "WEB-003": ("Cross-site request forgery indicator", "Suspicious request-origin and anti-CSRF validation-failure patterns", "web"),
    "WEB-004": ("Path traversal indicator", "Attempts to access files outside documented permitted paths", "web"),
    "WEB-005": ("File inclusion indicator", "Suspicious local or remote file-inclusion request patterns", "web"),
    "WEB-006": ("Command injection indicator", "Requests containing synthetic command-injection pattern indicators", "web"),
    "WEB-007": ("Directory enumeration", "Repeated probing of application path classes", "web"),
    "WEB-008": ("Sensitive endpoint probing", "Repeated requests to restricted endpoint classes", "web"),
    "WEB-009": ("Suspicious HTTP method usage", "Unexpected or disallowed HTTP methods for an endpoint class", "web"),
    "WEB-010": ("Malformed request anomaly", "Abnormally malformed application-request metadata", "web"),
    "API-001": ("Excessive API requests", "Abnormally high API request frequency", "api"),
    "API-002": ("API endpoint enumeration", "Systematic discovery of API endpoint classes", "api"),
    "API-003": ("Unauthorized API access", "Repeated API requests with denied authorization decisions", "api"),
    "API-004": ("API token misuse", "Suspicious patterns involving synthetic token references", "api"),
    "API-005": ("API privilege violation", "Requests exceeding the actor's documented synthetic permissions", "api"),
    "API-006": ("Parameter manipulation anomaly", "Suspicious changes to allowlisted request-parameter metadata", "api"),
    "API-007": ("API response anomaly", "Unusual API response-status or response-shape classifications", "api"),
    "API-008": ("API account switching", "One simulated source accessing multiple fictional accounts through APIs", "api"),
    "API-009": ("API rate-limit violations", "Repeated explicit rate-limit breaches", "api"),
    "API-010": ("API authentication bypass indicator", "Requests that appear to bypass expected authentication controls", "api"),
    "DATA-001": ("Excessive record access", "Unusually high fictional record-access volume", "data"),
    "DATA-002": ("Bulk data extraction", "Large-scale synthetic data retrieval", "data"),
    "DATA-003": ("Sensitive data access anomaly", "Unusual access to allowlisted sensitive data categories", "data"),
    "DATA-004": ("Unusual download activity", "Abnormal synthetic file-download patterns", "data"),
    "DATA-005": ("Repeated export activity", "Excessive data-export operations", "data"),
    "DATA-006": ("Unauthorized data modification", "Changes outside the actor's documented synthetic permissions", "data"),
    "DATA-007": ("Data deletion anomaly", "Unusual synthetic data-deletion activity", "data"),
    "DATA-008": ("Unusual data access timing", "Data access outside an explicitly supplied fictional time baseline", "data"),
    "DATA-009": ("Cross-account data access", "Access to records belonging to unrelated fictional accounts", "data"),
    "DATA-010": ("Data access and export sequence", "Suspicious data access followed by a related export operation", "data"),
}
PRIORITY2_RULES = MappingProxyType(dict(PRIORITY2_RULES))

BATCHES = (
    ("WEB-001", "WEB-002", "WEB-003"),
    ("WEB-004", "WEB-005", "WEB-006"),
    ("WEB-007", "WEB-008", "WEB-009"),
    ("WEB-010", "API-001", "API-002"),
    ("API-003", "API-004", "API-005"),
    ("API-006", "API-007", "API-008"),
    ("API-009", "API-010", "DATA-001"),
    ("DATA-002", "DATA-003", "DATA-004"),
    ("DATA-005", "DATA-006", "DATA-007"),
    ("DATA-008", "DATA-009", "DATA-010"),
)
