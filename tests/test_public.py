"""Public smoke tests for the Neighbor Discovery proxy."""

from __future__ import annotations

import pytest

from ndpproxy import (
    HOLD,
    IDLE,
    MAX_HITS,
    STAGES,
    format_address,
    in_prefix,
    lookup,
    normalize_mac,
    open_proxy_session,
    parameters,
    parse_address,
    register_entry,
    resolve_request,
)

MAC = "02:00:00:00:00:01"
OTHER = "02:00:00:00:00:02"
ADDRESS = "2001:db8:1::10"
OUTSIDE = "2001:db8:2::10"
CONFIG = {
    "prefixes": [("2001:db8:1::", 48)],
    "own": "2001:db8:1::1",
    "ports": ["eth1", "eth2"],
    "hold": HOLD,
    "idle": IDLE,
    "max_hits": MAX_HITS,
}


def table_with(address=ADDRESS, mac=MAC, port="eth2", now=0):
    return register_entry({}, address, mac, port, now)


def request(target=ADDRESS, src=MAC, ingress="eth1", now=10):
    return {"target": target, "src": src, "ingress": ingress, "now": now}


def test_hardware_address_forms_and_group_bit() -> None:
    assert normalize_mac("AA-BB-CC-00-11-22") == "aa:bb:cc:00:11:22"
    assert normalize_mac("0200.0000.0001") == "02:00:00:00:00:01"
    assert normalize_mac("02:00:00:00:00:01") == MAC
    with pytest.raises(ValueError):
        normalize_mac("01:00:5e:00:00:01")
    with pytest.raises(ValueError):
        normalize_mac("02:00-00:00:00:01")
    with pytest.raises(ValueError):
        normalize_mac("02:00:00:00:00")


def test_address_text_needs_one_gap_and_short_groups() -> None:
    assert parse_address("2001:db8::1") == bytes.fromhex("20010db8000000000000000000000001")
    assert parse_address("::") == b"\x00" * 16
    with pytest.raises(ValueError):
        parse_address("2001::db8::1")
    with pytest.raises(ValueError):
        parse_address("2001:db8:00000::1")
    with pytest.raises(ValueError):
        parse_address("2001:DB8::1")
    with pytest.raises(ValueError):
        parse_address("2001:db8:1:2:3:4:5")


def test_canonical_text_compresses_one_longest_left_run() -> None:
    tied = bytes.fromhex("20010db8000000000001000000000001")
    assert format_address(tied) == "2001:db8::1:0:0:1"
    single = bytes.fromhex("20010db8000000010002000300040005")
    assert format_address(single) == "2001:db8:0:1:2:3:4:5"
    tail = bytes.fromhex("20010db8111100000000000000000000")
    assert format_address(tail) == "2001:db8:1111::"
    assert format_address(parse_address("2001:db8:1::10")) == ADDRESS


def test_bindings_are_tentative_and_conflicts_are_refused() -> None:
    table = table_with()
    entry = lookup(table, ADDRESS)
    assert entry["state"] == "tentative"
    assert entry["added_at"] == 0
    again = register_entry(table, ADDRESS, MAC, "eth2", 3)
    assert lookup(again, ADDRESS)["added_at"] == 0
    assert lookup(again, ADDRESS)["revision"] == 2
    with pytest.raises(ValueError):
        register_entry(table, ADDRESS, OTHER, "eth2", 4)
    assert lookup(table, OUTSIDE) is None
    assert set(parameters()["stages"]) == set(STAGES)


def test_session_proxies_across_ports_and_reports_one_answer() -> None:
    table = table_with()
    session = open_proxy_session(table, request(src="02:00:00:00:00:0A"), CONFIG)
    assert session["state"] == "denied"
    assert session["reason"] == "mac_mismatch"
    upper = table_with(mac="02:00:00:00:00:0b")
    session = open_proxy_session(
        upper, request(target="2001:0db8:0001:0000:0000:0000:0000:0010", src="02:00:00:00:00:0B"), CONFIG
    )
    assert session["state"] == "proxied"
    assert session["answer"]["target"] == ADDRESS
    assert session["answer"]["mac"] == "02:00:00:00:00:0b"
    assert table["2001:db8:1::10"]["hits"] == 0
    assert session["table"]["2001:db8:1::10"]["hits"] == 1
    same = open_proxy_session(table, request(ingress="eth2"), CONFIG)
    assert (same["stage"], same["reason"]) == ("binding", "same_port")
    outside = open_proxy_session(table, request(target=OUTSIDE), CONFIG)
    assert outside["reason"] == "no_binding"
    assert resolve_request(table, request(), CONFIG)["state"] == "proxied"