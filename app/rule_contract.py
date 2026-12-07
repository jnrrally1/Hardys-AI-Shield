"""Stable alert rule IDs and the event types each rule may cite."""

import re

from app.log_parser import VALID_SIMULATED_SOURCE_IDS

_ACCOUNT_DESCRIPTION_PATTERNS = {
    "ACCOUNT-001": re.compile(
        r"Repeated fictional MFA failures; ACCOUNT001_META:v1\|threshold=([1-9][0-9]{0,2})"
        r"\|window=([1-9][0-9]{0,4})\|count=([1-9][0-9]{0,8})\Z"
    ),
    "ACCOUNT-002": re.compile(
        r"Repeated fictional password-reset requests; ACCOUNT002_META:v1\|threshold=([1-9][0-9]{0,2})"
        r"\|window=([1-9][0-9]{0,4})\|count=([1-9][0-9]{0,8})\Z"
    ),
    "ACCOUNT-003": re.compile(
        r"Simulated account lock recorded later than authentication failures; "
        r"ACCOUNT003_META:v1\|threshold=([1-9][0-9]{0,2})\|window=([1-9][0-9]{0,4})"
        r"\|failure_count=([1-9][0-9]{0,8})\|count=([1-9][0-9]{0,8})"
        r"\|lock_event=(SIM-[0-9a-f]{32}-[0-9]{4})\Z"
    ),
}
ACCOUNT_RULE_SEVERITIES = {
    "ACCOUNT-001": "medium",
    "ACCOUNT-002": "low",
    "ACCOUNT-003": "medium",
}

# Prototype bounds for all ACCOUNT-rule settings.
ACCOUNT_MIN_THRESHOLD = 2
ACCOUNT_MAX_THRESHOLD = 100
ACCOUNT_MIN_WINDOW_SECONDS = 1
ACCOUNT_MAX_WINDOW_SECONDS = 86_400
ACCOUNT_MAX_COUNT = 999_999_999


def valid_account_rule_numbers(threshold: object, window_seconds: object) -> bool:
    """Check settings using exact integer types so booleans are not accepted."""
    return (
        type(threshold) is int
        and ACCOUNT_MIN_THRESHOLD <= threshold <= ACCOUNT_MAX_THRESHOLD
        and type(window_seconds) is int
        and ACCOUNT_MIN_WINDOW_SECONDS <= window_seconds <= ACCOUNT_MAX_WINDOW_SECONDS
    )


def format_account_rule_description(
    rule_id: str, threshold: int, window_seconds: int, count: int,
    failure_count: int | None = None, lock_event_id: str | None = None,
) -> str:
    """Return the exact schema-v2 description envelope for an account rule."""
    if rule_id == "ACCOUNT-001":
        return ("Repeated fictional MFA failures; ACCOUNT001_META:v1|"
                f"threshold={threshold}|window={window_seconds}|count={count}")
    if rule_id == "ACCOUNT-002":
        return ("Repeated fictional password-reset requests; ACCOUNT002_META:v1|"
                f"threshold={threshold}|window={window_seconds}|count={count}")
    if rule_id == "ACCOUNT-003" and failure_count is not None and lock_event_id is not None:
        return ("Simulated account lock recorded later than authentication failures; "
                f"ACCOUNT003_META:v1|threshold={threshold}|window={window_seconds}|"
                f"failure_count={failure_count}|count={count}|lock_event={lock_event_id}")
    raise ValueError("Account rule description fields are invalid")


def parse_account_rule_description(rule_id: str, description: object) -> dict[str, object] | None:
    """Parse strict versioned envelopes; arbitrary prose and extra fields are rejected."""
    pattern = _ACCOUNT_DESCRIPTION_PATTERNS.get(rule_id)
    if pattern is None or not isinstance(description, str):
        return None
    match = pattern.fullmatch(description)
    if match is None:
        return None
    values = match.groups()
    if rule_id in {"ACCOUNT-001", "ACCOUNT-002"}:
        threshold, window, count = map(int, values)
        if (not valid_account_rule_numbers(threshold, window)
                or count < threshold or count > ACCOUNT_MAX_COUNT):
            return None
        parsed = {"threshold": threshold, "time_window_seconds": window, "count": count}
    else:
        threshold, window, failure_count, count = map(int, values[:4])
        lock_event_id = values[4]
        if (not valid_account_rule_numbers(threshold, window)
                or failure_count < threshold or failure_count > ACCOUNT_MAX_COUNT
                or count != failure_count + 1 or count > ACCOUNT_MAX_COUNT):
            return None
        parsed = {"minimum_failures": threshold, "time_window_seconds": window,
                  "failure_count": failure_count, "count": count,
                  "lock_event_id": lock_event_id}
    if format_account_rule_description(
        rule_id,
        parsed.get("threshold", parsed.get("minimum_failures")),
        parsed["time_window_seconds"], parsed["count"],
        parsed.get("failure_count"), parsed.get("lock_event_id"),
    ) != description:
        return None
    return parsed

AUTH003_DEVIATION_CODES = (
    "outside_permitted_utc_hours",
    "unapproved_simulated_source_id",
)
_AUTH003_DESCRIPTION = re.compile(
    r"Successful fictional login was outside simulated baseline; "
    r"AUTH003_META:v1\|baseline=1\|count=1\|source=(sim_src_01|sim_src_02|sim_src_03)"
    r"\|deviations=(outside_permitted_utc_hours(?:,unapproved_simulated_source_id)?|"
    r"unapproved_simulated_source_id)\Z"
)


def format_auth003_description(source_id: str, deviation_codes: list[str]) -> str:
    """Create the schema-v2-compatible canonical AUTH-003 metadata envelope."""
    return (
        "Successful fictional login was outside simulated baseline; "
        f"AUTH003_META:v1|baseline=1|count=1|source={source_id}|"
        f"deviations={','.join(deviation_codes)}"
    )


def parse_auth003_description(description: object) -> dict[str, object] | None:
    """Parse only the exact canonical representation used for AUTH-003 metadata."""
    if not isinstance(description, str):
        return None
    match = _AUTH003_DESCRIPTION.fullmatch(description)
    if match is None:
        return None
    source_id, encoded_codes = match.groups()
    codes = encoded_codes.split(",")
    if source_id not in VALID_SIMULATED_SOURCE_IDS or codes != [
        code for code in AUTH003_DEVIATION_CODES if code in codes
    ]:
        return None
    if len(codes) != len(set(codes)):
        return None
    return {"baseline_version": 1, "count": 1, "observed_source_id": source_id,
            "deviation_codes": codes}


def validate_auth003_alert_metadata(alert: dict) -> dict[str, object]:
    """Validate detector-side AUTH-003 fields against canonical stored metadata."""
    count = alert.get("count")
    version = alert.get("baseline_version")
    source_id = alert.get("observed_source_id")
    codes = alert.get("deviation_codes")
    if type(count) is not int or count != 1:
        raise ValueError("AUTH-003 count must be one")
    if type(version) is not int or version != 1:
        raise ValueError("AUTH-003 baseline version is invalid")
    if not isinstance(source_id, str) or source_id not in VALID_SIMULATED_SOURCE_IDS:
        raise ValueError("AUTH-003 simulated source is invalid")
    if (not isinstance(codes, list) or not codes or any(
        not isinstance(code, str) or code not in AUTH003_DEVIATION_CODES for code in codes
    ) or len(codes) != len(set(codes)) or codes != [
        code for code in AUTH003_DEVIATION_CODES if code in codes
    ]):
        raise ValueError("AUTH-003 deviation codes are invalid")
    if alert.get("severity") != "low":
        raise ValueError("AUTH-003 severity must be low")
    if "account" in alert and alert["account"] != alert.get("username"):
        raise ValueError("AUTH-003 account metadata is inconsistent")
    parsed = parse_auth003_description(alert.get("description"))
    if parsed is None or parsed != {
        "baseline_version": version, "count": count,
        "observed_source_id": source_id, "deviation_codes": codes,
    }:
        raise ValueError("AUTH-003 description metadata is inconsistent")
    if "message" in alert and alert["message"] != alert.get("description"):
        raise ValueError("AUTH-003 message metadata is inconsistent")
    return parsed

RULE_CONTRIBUTOR_TYPES = {
    "AUTH-001": frozenset({"login_failed"}),
    "AUTH-002": frozenset({"login_failed"}),
    "AUTH-003": frozenset({"login_success"}),
    "ACCOUNT-001": frozenset({"mfa_failed"}),
    "ACCOUNT-002": frozenset({"password_reset_requested"}),
    "ACCOUNT-003": frozenset({"account_locked", "login_failed", "mfa_failed"}),
}

# AUTH-002 intentionally spans multiple fictional accounts sharing one simulated source.
RULE_REQUIRES_USERNAME_MATCH = {
    rule_id: rule_id != "AUTH-002" for rule_id in RULE_CONTRIBUTOR_TYPES
}
RULE_REQUIRED_EVENT_TYPES = {
    "AUTH-001": frozenset({"login_failed"}),
    "AUTH-002": frozenset({"login_failed"}),
    "AUTH-003": frozenset({"login_success"}),
    "ACCOUNT-001": frozenset({"mfa_failed"}),
    "ACCOUNT-002": frozenset({"password_reset_requested"}),
    "ACCOUNT-003": frozenset({"account_locked"}),
}
RULE_REQUIRED_ALTERNATIVE_EVENT_TYPES = {
    "ACCOUNT-003": frozenset({"login_failed", "mfa_failed"}),
}
RULE_MINIMUM_DISTINCT_USERNAMES = {"AUTH-002": 3}
RULE_REQUIRES_SINGLE_SOURCE = frozenset({"AUTH-002"})

VALID_RULE_IDS = frozenset(RULE_CONTRIBUTOR_TYPES)
