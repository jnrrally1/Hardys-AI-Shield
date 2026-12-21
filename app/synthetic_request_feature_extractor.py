"""Bounded, in-memory feature extraction for fictional request samples.

This adapter exists only for synthetic fixtures. It never writes or logs the
sample and returns only allowlisted categorical features plus metadata.
It is not a production web-server log parser.
"""
import re
from typing import Any
from urllib.parse import unquote

from app.log_parser import VALID_SIMULATED_SOURCE_IDS, VALID_USERNAMES
from app.request_classifier import (
    RequestClassificationError,
    classify_synthetic_request,
)

MAX_SAMPLE_LENGTH = 512

_SQLI = re.compile(r"""['"]\s*(?:or|and)\s+\d+\s*=\s*\d+""", re.IGNORECASE)
_SCRIPT = re.compile(r"<\s*script\b", re.IGNORECASE)
_EVENT_HANDLER = re.compile(r"\bon[a-z]{3,20}\s*=", re.IGNORECASE)
_TRAVERSAL = re.compile(r"(?:\.\.[/\\]|%2e%2e(?:%2f|/))", re.IGNORECASE)
# A parameter merely named file/include/template is common benign input.
# Require a path or explicit stream/remote target before classifying inclusion.
_INCLUDE = re.compile(
    r"(?:file|include|template)=(?:https?://|php://|data:|"
    r"(?:\.\.?[/\\]|%2e%2e(?:%2f|/)))[^&]{1,120}",
    re.IGNORECASE,
)
_SHELL_CONTROL = re.compile(r"(?:;|&&|\|\|)\s*(?:id|whoami|uname)\b", re.IGNORECASE)
_SHELL_SUBSTITUTION = re.compile(r"\$\(", re.IGNORECASE)
_BAD_PERCENT = re.compile(r"%(?![0-9a-f]{2})", re.IGNORECASE)

_SAMPLE_FIELDS = frozenset({
    "event_id", "username", "simulated_source_id", "timestamp", "simulated",
    "request_ref", "endpoint_class", "http_method", "path_class", "origin_class",
    "csrf_decision", "request_shape", "response_class", "synthetic_request_sample",
})


class SyntheticFeatureExtractionError(ValueError):
    """A fictional request sample is outside the safe extraction boundary."""


def extract_synthetic_request_features(record: Any) -> dict[str, Any]:
    """Extract structural features from one bounded fictional request sample.

    The raw-like sample is transient input only. The returned event never
    contains it. Only an explicit simulated=True marker, allowlisted fictional
    account/source IDs, and a short printable sample are accepted.
    """
    if not isinstance(record, dict) or set(record) != _SAMPLE_FIELDS:
        raise SyntheticFeatureExtractionError(
            "Synthetic sample fields do not match the extraction contract"
        )
    if record["simulated"] is not True:
        raise SyntheticFeatureExtractionError("Only explicitly synthetic samples are accepted")
    if record["username"] not in VALID_USERNAMES:
        raise SyntheticFeatureExtractionError("Only fictional test accounts are accepted")
    if record["simulated_source_id"] not in VALID_SIMULATED_SOURCE_IDS:
        raise SyntheticFeatureExtractionError("Only fictional source IDs are accepted")

    sample = record["synthetic_request_sample"]
    if (not isinstance(sample, str) or not sample or len(sample) > MAX_SAMPLE_LENGTH
            or any(ord(char) < 32 or ord(char) > 126 for char in sample)):
        raise SyntheticFeatureExtractionError("Synthetic sample is outside the bounded text format")

    # Inspect one percent-decoded view as well as the original. This catches
    # common encoded indicators without recursively decoding attacker-controlled
    # input or retaining the submitted sample in the output.
    decoded_sample = unquote(sample)
    sample_views = (sample, decoded_sample)

    features = []
    if any(_SQLI.search(view) for view in sample_views):
        features.extend(("quote_delimiter_observed", "boolean_operator_pair_observed"))
    if any(_SCRIPT.search(view) for view in sample_views):
        features.append("script_tag_context_observed")
    if any(_EVENT_HANDLER.search(view) for view in sample_views):
        features.append("event_handler_attribute_observed")
    if any(_TRAVERSAL.search(view) for view in sample_views):
        features.append("parent_directory_segment_observed")
    if any(_INCLUDE.search(view) for view in sample_views):
        features.append("include_target_shape_observed")
    if any(_SHELL_CONTROL.search(view) for view in sample_views):
        features.append("shell_control_operator_observed")
    if any(_SHELL_SUBSTITUTION.search(view) for view in sample_views):
        features.append("shell_substitution_shape_observed")
    if _BAD_PERCENT.search(sample):
        features.append("invalid_percent_encoding_observed")

    feature_record = {
        key: value for key, value in record.items()
        if key != "synthetic_request_sample"
    }
    feature_record["feature_codes"] = features
    try:
        return classify_synthetic_request(feature_record)
    except RequestClassificationError:
        raise SyntheticFeatureExtractionError(
            "Synthetic sample metadata does not satisfy event contract v3"
        ) from None
