"""Public smoke tests for DANE TLSA rollover."""

from __future__ import annotations

import hashlib

import pytest

from daneroll import (
    apply_phase,
    canonical_records,
    cert_association,
    limits,
    match_bundle,
    parse_tlsa,
    rollover_plan,
    tlsa_status,
)

CERT_A = b"\x30\x01" + bytes(range(20))
SPKI_A = b"\x30\x02" + bytes(range(24))
CERT_B = b"\x30\x03" + bytes(range(18))
SPKI_B = b"\x30\x04" + bytes(range(22))
BUNDLE_A = {"cert": CERT_A, "spki": SPKI_A, "label": "a"}
BUNDLE_B = {"cert": CERT_B, "spki": SPKI_B, "label": "b"}
NOW = 100000


def association(bundle, selector=1, matching=1):
    material = bundle["cert"] if selector == 0 else bundle["spki"]
    if matching == 0:
        return material.hex()
    if matching == 1:
        return hashlib.sha256(material).hexdigest()
    return hashlib.sha512(material).hexdigest()


def line(bundle, usage=3, selector=1, matching=1):
    return "%d %d %d %s" % (usage, selector, matching, association(bundle, selector, matching))


def records(*bundles):
    return "\n".join(line(bundle) for bundle in bundles)


def bundles(current=BUNDLE_A, nxt=BUNDLE_B):
    return {"current": current, "next": nxt}


def state(phase="stable", phase_since=0, serial=5, published=None):
    return {
        "zone": "example.com.",
        "phase": phase,
        "phase_since": phase_since,
        "serial": serial,
        "records": list(published or []),
    }


def test_limits_follow_the_mode() -> None:
    default = limits()
    assert default["mode"] == "default"
    assert (default["publish_window"], default["retire_window"]) == (3600, 7200)
    fast = limits("fast")
    assert (fast["publish_window"], fast["retire_window"]) == (300, 600)
    assert fast["max_records"] == 4
    with pytest.raises(ValueError):
        limits("turbo")


def test_records_parse_and_canonicalise() -> None:
    first = line(BUNDLE_A)
    second = line(BUNDLE_B)
    parsed = parse_tlsa(first + " ; note\n" + second + "\n")
    assert len(parsed) == 2
    assert parsed[0]["usage"] == 3 and parsed[0]["selector"] == 1 and parsed[0]["matching"] == 1
    canonical = canonical_records(parsed)
    assert canonical == sorted(canonical, key=lambda item: (item[0], item[1], item[2], item[3]))
    assert len(canonical_records(parsed + parsed)) == 2
    assert canonical_records(parsed)[0][3] == min(item[3] for item in canonical)
    with pytest.raises(ValueError):
        parse_tlsa("3 1 1")
    with pytest.raises(ValueError):
        parse_tlsa("9 1 1 " + "ab" * 32)
    with pytest.raises(ValueError):
        parse_tlsa("3 1 1 zz")


def test_association_uses_selector_and_matching() -> None:
    assert cert_association(BUNDLE_A, 0, 1) == hashlib.sha256(CERT_A).hexdigest()
    assert cert_association(BUNDLE_A, 1, 1) == hashlib.sha256(SPKI_A).hexdigest()
    assert cert_association(BUNDLE_A, 0, 1) != cert_association(BUNDLE_A, 1, 1)
    assert cert_association(BUNDLE_A, 1, 2) == hashlib.sha512(SPKI_A).hexdigest()
    assert len(cert_association(BUNDLE_A, 1, 2)) == 128
    assert cert_association(BUNDLE_A, 0, 0) == CERT_A.hex()
    with pytest.raises(ValueError):
        cert_association(BUNDLE_A, 0, 3)
    parsed = parse_tlsa(line(BUNDLE_A))[0]
    assert match_bundle(parsed, BUNDLE_A) is True
    assert match_bundle(parsed, BUNDLE_B) is False
    assert match_bundle(parsed, None) is False


def test_plan_publishes_both_sets_first() -> None:
    zone = state()
    plan = rollover_plan(records(BUNDLE_A, BUNDLE_B), bundles(), NOW, zone)
    assert plan["state"] == "planned"
    assert plan["action"] == "publish"
    assert plan["phase"] == "publish_next"
    assert plan["stages"] == ["parse", "shape", "canonical", "associate", "policy", "settle"]
    assert plan["serial"] == 5
    assert len(plan["records"]) == 2
    refused = rollover_plan(records(BUNDLE_A), bundles(), NOW, zone)
    assert refused["state"] == "rejected"
    assert refused["stage"] == "policy"
    assert refused["reason"] == "phase_mismatch"
    assert refused["records"] is None
    unknown = rollover_plan(records(BUNDLE_A, {"cert": b"\x30\x09", "spki": b"\x30\x0a"}), bundles(), NOW, zone)
    assert unknown["stage"] == "associate"
    assert unknown["reason"] == "unknown_association"


def test_phase_walk_moves_serials_by_one() -> None:
    zone = state()
    publish = rollover_plan(records(BUNDLE_A, BUNDLE_B), bundles(), NOW, zone)
    done = apply_phase(zone, publish)
    assert done["phase"] == "publish_next"
    assert done["serial"] == 6
    with pytest.raises(ValueError):
        apply_phase(zone, publish)
    waiting = rollover_plan(records(BUNDLE_A, BUNDLE_B), bundles(), NOW + 3599, zone)
    assert waiting["state"] == "waiting"
    assert waiting["reason"] == "publish_window"
    activate = rollover_plan(records(BUNDLE_A, BUNDLE_B), bundles(), NOW + 3600, zone)
    assert activate["state"] == "planned"
    assert activate["action"] == "activate"
    assert activate["phase"] == "active_next"
    served = [item[3] for item in activate["records"]]
    assert served == [association(BUNDLE_B)]
    done = apply_phase(zone, activate)
    assert done["phase"] == "active_next"
    assert done["serial"] == 7
    assert [item[3] for item in tlsa_status(zone)["records"]] == [association(BUNDLE_B)]
    settled = rollover_plan(records(BUNDLE_B), bundles(), NOW + 3600 + 7200, zone)
    assert settled["action"] == "settle"
    assert settled["phase"] == "stable"
    apply_phase(zone, settled)
    assert zone["phase"] == "stable"
    assert zone["serial"] == 8