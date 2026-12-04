"""Neighbor Discovery proxy admission control.

A gateway that answers neighbor solicitations on behalf of hosts behind other
ports runs every request through six ordered stages -- decode, normalize,
binding, ownership, policy, verdict.  The first stage that refuses a request
ends the walk: the session keeps the stages it reached, carries no answer and
returns the caller's table untouched.

A binding moves from tentative to active once it is older than the hold time,
and back to stale when it has been silent for longer than the idle window.  The
table is never modified in place; every walk returns a fresh table, so replaying
the same request against the same table yields the same session byte for byte.
"""

from __future__ import annotations

import hashlib

ERROR = "invalid ndp proxy request"

STAGES = ["decode", "normalize", "binding", "ownership", "policy", "verdict"]

HOLD = 5
IDLE = 300
MAX_HITS = 3
SEPARATORS = (":", "-", ".")

HEX = "0123456789abcdef"


def parameters():
    """Times, limits and separators the proxy works with."""
    return {
        "hold": HOLD,
        "idle": IDLE,
        "max_hits": MAX_HITS,
        "separators": list(SEPARATORS),
        "stages": list(STAGES),
    }


def normalize_mac(text):
    """Dotted, dashed or colon separated hardware address in lower case."""
    if not isinstance(text, str):
        raise ValueError(ERROR)
    body = text.strip().lower()
    if not body:
        raise ValueError(ERROR)
    kinds = {sep for sep in SEPARATORS if sep in body}
    if len(kinds) > 1:
        raise ValueError(ERROR)
    sep = kinds.pop() if kinds else ""
    if sep == ".":
        parts = body.split(sep)
        if len(parts) != 3 or any(len(part) != 4 for part in parts):
            raise ValueError(ERROR)
        digits = "".join(parts)
    elif sep:
        parts = body.split(sep)
        if len(parts) != 6 or any(len(part) != 2 for part in parts):
            raise ValueError(ERROR)
        digits = "".join(parts)
    else:
        if len(body) != 12:
            raise ValueError(ERROR)
        digits = body
    if any(ch not in HEX for ch in digits):
        raise ValueError(ERROR)
    raw = bytes.fromhex(digits)
    if raw[0] & 0x01:
        raise ValueError(ERROR)
    if raw == b"\x00" * 6 or raw == b"\xff" * 6:
        raise ValueError(ERROR)
    return ":".join(f"{byte:02x}" for byte in raw)


def parse_address(text):
    """Lower case hexadecimal IPv6 text into sixteen octets."""
    if not isinstance(text, str):
        raise ValueError(ERROR)
    body = text.strip()
    if not body:
        raise ValueError(ERROR)
    if ":::" in body or body.count("::") > 1:
        raise ValueError(ERROR)
    head, gap, tail = body.partition("::")
    head_parts = head.split(":") if head else []
    tail_parts = tail.split(":") if tail else []
    for group in head_parts + tail_parts:
        if not 1 <= len(group) <= 4:
            raise ValueError(ERROR)
        if any(ch not in HEX for ch in group):
            raise ValueError(ERROR)
    if gap:
        if len(head_parts) + len(tail_parts) > 7:
            raise ValueError(ERROR)
        filler = 8 - len(head_parts) - len(tail_parts)
        groups = head_parts + ["0"] * filler + tail_parts
    else:
        if len(head_parts) != 8:
            raise ValueError(ERROR)
        groups = head_parts
    return b"".join(int(group, 16).to_bytes(2, "big") for group in groups)


def format_address(raw):
    """Canonical text: no leading zeros, one longest run of zeros compressed."""
    data = bytes(raw)
    if len(data) != 16:
        raise ValueError(ERROR)
    groups = [int.from_bytes(data[pos : pos + 2], "big") for pos in range(0, 16, 2)]
    best_at = -1
    best_len = 0
    index = 0
    while index < 8:
        if groups[index]:
            index += 1
            continue
        end = index
        while end < 8 and not groups[end]:
            end += 1
        if end - index >= 2 and end - index > best_len:
            best_len = end - index
            best_at = index
        index = end
    words = [f"{group:x}" for group in groups]
    if best_len >= 2:
        return ":".join(words[:best_at]) + "::" + ":".join(words[best_at + best_len :])
    return ":".join(words)


def in_prefix(address, net, length):
    """True when the address sits inside the given prefix."""
    raw = (
        bytes(address)
        if isinstance(address, (bytes, bytearray))
        else parse_address(address)
    )
    if len(raw) != 16:
        raise ValueError(ERROR)
    prefix = bytes(net) if isinstance(net, (bytes, bytearray)) else parse_address(net)
    if len(prefix) != 16:
        raise ValueError(ERROR)
    if not 0 <= length <= 128:
        raise ValueError(ERROR)
    full, rest = divmod(length, 8)
    if raw[:full] != prefix[:full]:
        return False
    if rest:
        mask = (0xFF << (8 - rest)) & 0xFF
        return (raw[full] & mask) == (prefix[full] & mask)
    return True


def register_entry(table, address, mac, port, now):
    """Tentative binding for one address, refusing a second hardware address."""
    ledger = {key: dict(value) for key, value in table.items()}
    canonical = format_address(parse_address(address))
    hardware = normalize_mac(mac)
    if not isinstance(port, str) or not port:
        raise ValueError(ERROR)
    if not isinstance(now, int) or now < 0:
        raise ValueError(ERROR)
    old = ledger.get(canonical)
    if old is not None and old["mac"] != hardware:
        raise ValueError(ERROR)
    entry = {
        "address": canonical,
        "mac": hardware,
        "port": port,
        "state": "active" if old is not None and old["state"] == "active" else "tentative",
        "added_at": old["added_at"] if old is not None else now,
        "last_seen": now if old is None else max(old["last_seen"], now),
        "hits": 0 if old is None else old["hits"],
        "revision": 1 if old is None else old["revision"] + 1,
    }
    if old is not None:
        # Re-registering the same hardware address only refreshes the recency
        # and revision; the port and registration time stay as first recorded.
        entry["port"] = old["port"]
        entry["state"] = old["state"]
        entry["hits"] = old["hits"]
    ledger[canonical] = entry
    return ledger


def lookup(table, address):
    """The binding for an address, or None."""
    canonical = format_address(parse_address(address))
    entry = table.get(canonical)
    return dict(entry) if entry is not None else None


def resolve_request(table, request, config):
    """Verdict and answer for one solicitation, without the stage trace."""
    result = open_proxy_session(table, request, config)
    return {
        "state": result["state"],
        "stage": result["stage"],
        "reason": result["reason"],
        "answer": result["answer"],
        "accepted": result["state"] == "proxied",
    }


def open_proxy_session(table, request, config):
    """Every stage in order; a refusal keeps the caller's table and no answer."""
    stages = list(STAGES)
    config = dict(config or {})
    hold = config.get("hold", HOLD)
    idle = config.get("idle", IDLE)
    limit = config.get("max_hits", MAX_HITS)
    ports = tuple(config.get("ports", ()))
    result = {
        "state": "denied",
        "stage": "decode",
        "reason": "",
        "stages": ["decode"],
        "answer": None,
        "table": {key: dict(value) for key, value in table.items()},
    }
    if not isinstance(request, dict):
        result["reason"] = "bad_request"
        return result
    ingress = request.get("ingress")
    now = request.get("now")
    if not isinstance(ingress, str) or not isinstance(now, int) or now < 0:
        result["reason"] = "bad_request"
        return result
    if ports and ingress not in ports:
        result["reason"] = "unknown_ingress"
        return result

    result["stage"] = "normalize"
    try:
        target = format_address(parse_address(request.get("target")))
        hardware = normalize_mac(request.get("src"))
    except ValueError:
        result["stages"] = stages[:2]
        result["reason"] = "bad_request"
        return result

    result["stage"] = "binding"
    entry = table.get(target)
    if entry is None:
        result["stages"] = stages[:3]
        result["reason"] = "no_binding"
        return result
    if entry["mac"] != hardware:
        result["stages"] = stages[:3]
        result["reason"] = "mac_mismatch"
        return result
    if entry["port"] == ingress:
        result["stages"] = stages[:3]
        result["reason"] = "same_port"
        return result

    result["stage"] = "ownership"
    prefixes = config.get("prefixes", ())
    if not any(in_prefix(target, net, length) for net, length in prefixes):
        result["stages"] = stages[:4]
        result["reason"] = "out_of_prefix"
        return result
    own = config.get("own")
    if own is not None and format_address(parse_address(own)) == target:
        result["stages"] = stages[:4]
        result["reason"] = "own_address"
        return result

    result["stage"] = "policy"
    state = entry["state"]
    if state == "tentative":
        if now - entry["added_at"] < hold:
            result["stages"] = stages[:5]
            result["reason"] = "not_active"
            return result
        state = "active"
    if state == "stale":
        result["stages"] = stages[:5]
        result["reason"] = "stale_entry"
        return result
    if now - entry["last_seen"] > idle:
        result["stages"] = stages[:5]
        result["reason"] = "stale_entry"
        return result
    if entry["hits"] >= limit:
        result["stages"] = stages[:5]
        result["reason"] = "rate_limited"
        return result

    result["state"] = "proxied"
    result["stage"] = "verdict"
    result["stages"] = stages
    updated = dict(entry)
    updated["state"] = state
    updated["hits"] = entry["hits"] + 1
    updated["last_seen"] = now
    result["table"][target] = updated
    blob = target.encode("ascii") + bytes.fromhex(entry["mac"].replace(":", ""))
    blob += entry["port"].encode("ascii")
    result["answer"] = {
        "target": target,
        "mac": entry["mac"],
        "port": entry["port"],
        "digest": hashlib.sha256(blob).hexdigest(),
    }
    return result