"""DANE TLSA rollover between two certificate bundles.

A zone publishes a TLSA set described by usage, selector, matching type and the
certificate association data.  A rollover moves through four phases: stable,
publish_next, active_next and back to stable.  The next set is published next to
the current one for a publish window, then only the next set is served for a
retire window, and only then does the zone settle.  Every association is checked
against the bundle it names, selector zero means the whole certificate, selector
one means the subject public key info, matching one is SHA-256, matching two is
SHA-512.  A plan may only be applied once for the serial it was built on.
"""

from __future__ import annotations

import hashlib

ERROR = "invalid tlsa object"

STAGES = ["parse", "shape", "canonical", "associate", "policy", "settle"]

MODES = {
    "default": {"publish_window": 3600, "retire_window": 7200, "max_records": 4},
    "fast": {"publish_window": 300, "retire_window": 600, "max_records": 4},
}
DEFAULT_MODE = "default"
PHASES = ("stable", "publish_next", "active_next")
MATCH_SIZES = {0: None, 1: 64, 2: 128}
HEX = frozenset("0123456789abcdef")


def limits(mode=DEFAULT_MODE):
    """Return the windows and caps that a plan in this mode must obey."""
    if mode not in MODES:
        raise ValueError(ERROR)
    entry = MODES[mode]
    return {
        "mode": mode,
        "publish_window": entry["publish_window"],
        "retire_window": entry["retire_window"],
        "max_records": entry["max_records"],
    }


def _int(value, low, high):
    try:
        number = int(str(value))
    except ValueError as exc:
        raise ValueError(ERROR) from exc
    if not low <= number <= high:
        raise ValueError(ERROR)
    return number


def parse_tlsa(text):
    """Read TLSA records in presentation format."""
    records = []
    for raw in str(text).splitlines():
        body = raw.split(";", 1)[0].strip()
        if not body:
            continue
        parts = body.split()
        if len(parts) != 4:
            raise ValueError(ERROR)
        usage, selector, matching, data = parts
        payload = str(data).strip().lower()
        if not payload or any(item not in HEX for item in payload):
            raise ValueError(ERROR)
        records.append(
            {
                "usage": _int(usage, 0, 3),
                "selector": _int(selector, 0, 1),
                "matching": _int(matching, 0, 2),
                "data": payload,
            }
        )
    return records


def canonical_records(records):
    """Order records and fold exact repetition."""
    seen = set()
    result = []
    for record in records:
        key = (record["usage"], record["selector"], record["matching"], record["data"])
        if key in seen:
            continue
        seen.add(key)
        result.append([key[0], key[1], key[2], key[3]])
    result.sort(key=lambda item: (item[0], item[1], item[2], item[3]))
    return result


def cert_association(bundle, selector, matching):
    """Association data of one bundle under a selector and matching type."""
    kind = int(matching)
    selector = int(selector)
    if selector == 0:
        material = bundle["cert"]
    elif selector == 1:
        material = bundle["spki"]
    else:
        raise ValueError(ERROR)
    payload = bytes(material)
    if kind == 0:
        return payload.hex()
    if kind == 1:
        return hashlib.sha256(payload).hexdigest()
    if kind == 2:
        return hashlib.sha512(payload).hexdigest()
    raise ValueError(ERROR)


def match_bundle(record, bundle):
    """True when a record describes this bundle."""
    if bundle is None:
        return False
    expected = cert_association(bundle, record["selector"], record["matching"])
    return expected == record["data"]


def _refuse(result, attempted, reason):
    result["reason"] = reason
    result["stages"] = list(attempted)
    result["records"] = None
    return result


def rollover_plan(records_text, bundles, now, state, mode=DEFAULT_MODE):
    """Build the next rollover step and report the first refusal."""
    caps = limits(mode)
    result = {
        "state": "rejected",
        "stage": "parse",
        "reason": "",
        "stages": [],
        "records": None,
        "action": "",
        "phase": state["phase"],
        "phase_since": state["phase_since"],
        "serial": state["serial"],
        "now": int(now),
        "mode": mode,
    }
    attempted = ["parse"]
    try:
        records = parse_tlsa(records_text)
    except ValueError:
        return _refuse(result, attempted, "malformed_record")
    result["stage"] = "shape"
    attempted.append("shape")
    if not records or len(records) > caps["max_records"]:
        return _refuse(result, attempted, "record_count")
    for record in records:
        size = MATCH_SIZES[record["matching"]]
        if size is not None and len(record["data"]) != size:
            return _refuse(result, attempted, "bad_digest_length")
    result["stage"] = "canonical"
    attempted.append("canonical")
    target = canonical_records(records)
    result["stage"] = "associate"
    attempted.append("associate")
    current = bundles.get("current")
    nxt = bundles.get("next")
    with_current = 0
    with_next = 0
    for record in records:
        here = match_bundle(record, current)
        there = match_bundle(record, nxt)
        if not here and not there:
            return _refuse(result, attempted, "unknown_association")
        if here:
            with_current += 1
        if there:
            with_next += 1
    total = len(records)
    covered = with_current + with_next >= total
    only_current = covered and with_current > 0 and with_next == 0
    only_next = covered and with_next > 0 and with_current == 0
    both = covered and with_current > 0 and with_next > 0
    result["stage"] = "policy"
    attempted.append("policy")
    phase = state["phase"]
    elapsed = int(now) - int(state["phase_since"])
    next_only = canonical_records([record for record in records if match_bundle(record, nxt)])
    if phase == "stable":
        if nxt is None:
            if not only_current:
                return _refuse(result, attempted, "phase_mismatch")
            action = "steady"
            target = canonical_records(records)
        else:
            if not both:
                return _refuse(result, attempted, "phase_mismatch")
            action = "publish"
            new_phase = "publish_next"
    elif phase == "publish_next":
        if not both:
            return _refuse(result, attempted, "phase_mismatch")
        if elapsed < caps["publish_window"]:
            result.update(state="waiting", stage="policy", reason="publish_window")
            result["stages"] = list(attempted)
            result["records"] = target
            result["action"] = "wait"
            return result
        action = "activate"
        new_phase = "active_next"
        target = next_only
    elif phase == "active_next":
        if not only_next:
            return _refuse(result, attempted, "phase_mismatch")
        target = next_only
        if elapsed < caps["retire_window"]:
            result.update(state="waiting", stage="policy", reason="retire_window")
            result["stages"] = list(attempted)
            result["records"] = target
            result["action"] = "wait"
            return result
        action = "settle"
        new_phase = "stable"
    else:
        return _refuse(result, attempted, "unknown_phase")
    result["stage"] = "settle"
    attempted.append("settle")
    result.update(
        state="planned" if action != "steady" else "steady",
        stage="settle",
        reason="",
        stages=list(attempted),
        records=target,
        action=action,
        phase=new_phase if action != "steady" else "stable",
        phase_since=int(now) if action != "steady" else state["phase_since"],
    )
    return result


def apply_phase(state, plan):
    """Apply one plan once; the serial moves by exactly one."""
    if plan["state"] not in ("planned", "steady"):
        raise ValueError(ERROR)
    if int(plan["serial"]) != state["serial"]:
        raise ValueError(ERROR)
    state["phase"] = plan["phase"]
    state["phase_since"] = int(plan["phase_since"])
    state["records"] = [list(item) for item in plan["records"]]
    state["serial"] += 1
    return {
        "state": "applied",
        "phase": state["phase"],
        "serial": state["serial"],
        "records": [list(item) for item in state["records"]],
    }


def tlsa_status(state):
    """Summarise the published TLSA set and the rollover phase."""
    return {
        "zone": state["zone"],
        "phase": state["phase"],
        "phase_since": state["phase_since"],
        "serial": state["serial"],
        "count": len(state["records"]),
        "records": [list(item) for item in state["records"]],
    }