
import pytest

from app.adapters.snort import (
    extract_ip,
    normalize_snort_event,
    parse_snort_timestamp,
)
from app.schemas.normalized_event import NormalizedEvent


def test_normalize_snort_icmp_alert():
    raw_event = {
        "timestamp": "11/28-19:34:34.738269",
        "pkt_num": 688,
        "proto": "ICMP",
        "pkt_len": 84,
        "dir": "C2S",
        "src_ap": "172.26.237.71:0",
        "dst_ap": "1.1.1.1:0",
        "rule": "1:1000001:1",
        "action": "allow",
    }

    event = normalize_snort_event(raw_event)

    assert isinstance(event, NormalizedEvent)
    assert event.source == "snort"
    assert event.event_type == "SNORT_ICMP"
    assert event.severity == "medium"
    assert event.source_ip == "172.26.237.71"
    assert event.destination_ip == "1.1.1.1"
    assert event.timestamp is not None
    assert event.raw_event == raw_event


def test_extract_ipv4_address():
    assert extract_ip("192.168.1.10:443") == "192.168.1.10"


def test_extract_ipv6_address():
    assert extract_ip("[2001:db8::1]:443") == "2001:db8::1"


def test_extract_invalid_ip():
    assert extract_ip("invalid:443") is None


def test_parse_snort_timestamp():
    timestamp = parse_snort_timestamp("11/28-19:34:34.738269")

    assert timestamp is not None
    assert timestamp.month == 11
    assert timestamp.day == 28
    assert timestamp.hour == 19


def test_invalid_snort_timestamp():
    assert parse_snort_timestamp("invalid-timestamp") is None


def test_reject_missing_snort_rule():
    with pytest.raises(ValueError):
        normalize_snort_event({
            "proto": "ICMP",
        })


def test_reject_non_object_snort_event():
    with pytest.raises(ValueError):
        normalize_snort_event("invalid")
