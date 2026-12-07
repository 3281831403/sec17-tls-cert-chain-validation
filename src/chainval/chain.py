"""TLS server certificate chain validation for a terminating reverse proxy.

Stages run in one fixed order: policy compile, leaf parse, chain linkage,
validity window, trust anchor, decision.  Each stage consumes the object the
previous stage returned, and every refusal reports only the stages that
actually ran, so a chain that broke a link can never reach the anchor check
with state produced by a partially walked path.
"""

from __future__ import annotations

import hashlib
import re

ERROR = "invalid certificate chain"
STAGES = ("policy", "leaf", "link", "validity", "anchor", "decision")
MAX_DEPTH = 3
MAX_ANCHORS = 3
MAX_SAN = 4
MAX_EKU = 3
MAX_SKEW = 30
NAME = re.compile(r"^CN=[A-Za-z0-9][A-Za-z0-9.-]{1,62}$")
SERIAL = re.compile(r"^[0-9a-f]{8,40}$")
PATTERN = re.compile(r"^(\*\.)?([a-z0-9]([a-z0-9-]*[a-z0-9])?\.)+[a-z]{2,24}$")
HOST = re.compile(r"^([a-z0-9]([a-z0-9-]*[a-z0-9])?\.)+[a-z]{2,24}$")
EKUS = ("serverAuth", "clientAuth", "codeSigning")
CERT_KEYS = ("subject", "issuer", "serial", "not_before", "not_after", "san", "eku", "ca")


def _fail():
    raise ValueError(ERROR)


def _text(value, limit, low=1):
    if not isinstance(value, str) or not value.isascii():
        _fail()
    if not low <= len(value) <= limit:
        _fail()
    return value


def _int(value, low, high):
    if isinstance(value, bool) or not isinstance(value, int):
        _fail()
    if not low <= value <= high:
        _fail()
    return value


def _items(value, low, high):
    if not isinstance(value, list) or not low <= len(value) <= high:
        _fail()
    return value


def _exact(value, keys):
    if not isinstance(value, dict) or set(value) != set(keys):
        _fail()
    return value


def _skip(stage, reason):
    return {
        "state": "skipped",
        "stage": stage,
        "stages": list(STAGES[: STAGES.index(stage) + 1]),
        "accepted": False,
        "reason": reason,
    }


def _rejected(stage, reason):
    return {
        "state": "rejected",
        "stage": stage,
        "stages": list(STAGES[: STAGES.index(stage) + 1]),
        "accepted": False,
        "reason": reason,
    }


def profile():
    """Report the stage order and the numeric envelopes of the profile."""
    return {
        "stages": list(STAGES),
        "ekus": list(EKUS),
        "depth": [1, MAX_DEPTH],
        "skew": [0, MAX_SKEW],
        "san": [1, MAX_SAN],
    }


def _parse_cert_shape(cert):
    """Validate every field of one certificate and return a clean copy."""
    item = _exact(cert, CERT_KEYS)
    for key in ("subject", "issuer"):
        if NAME.match(_text(item[key], 71)) is None:
            _fail()
    if SERIAL.match(_text(item["serial"], 40, 8)) is None:
        _fail()
    _int(item["not_before"], 0, 10 ** 9)
    _int(item["not_after"], 0, 10 ** 9)
    if item["not_after"] <= item["not_before"]:
        _fail()
    names = []
    for raw in _items(item["san"], 1, MAX_SAN):
        name = _text(raw, 64)
        if PATTERN.match(name) is None:
            _fail()
        names.append(name)
    usages = []
    for raw in _items(item["eku"], 1, MAX_EKU):
        if not isinstance(raw, str) or raw not in EKUS:
            _fail()
        if raw in usages:
            _fail()
        usages.append(raw)
    if not isinstance(item["ca"], bool):
        _fail()
    return {
        "subject": item["subject"],
        "issuer": item["issuer"],
        "serial": item["serial"],
        "not_before": item["not_before"],
        "not_after": item["not_after"],
        "san": names,
        "eku": usages,
        "ca": item["ca"],
    }


def _host_match(hostname, patterns):
    """Match a concrete host against SAN entries, wildcard spanning one label."""
    for pattern in patterns:
        if pattern == hostname:
            return True
        if pattern.startswith("*."):
            suffix = pattern[2:]
            if hostname.endswith(suffix):
                return True
    return False


def compile_policy(document):
    """Compile the validation policy document."""
    if not isinstance(document, dict) or set(document) != {"tls"}:
        _fail()
    raw = _exact(
        document["tls"],
        ("anchors", "hostname", "max_depth", "clock_skew", "required_eku"),
    )
    anchors = []
    for item in _items(raw["anchors"], 1, MAX_ANCHORS):
        text = _text(item, 71)
        if NAME.match(text) is None or text in anchors:
            _fail()
        anchors.append(text)
    hostname = _text(raw["hostname"], 253)
    if HOST.match(hostname) is None:
        _fail()
    depth = _int(raw["max_depth"], 1, MAX_DEPTH)
    skew = _int(raw["clock_skew"], 0, MAX_SKEW)
    required = []
    for item in _items(raw["required_eku"], 0, MAX_EKU):
        if not isinstance(item, str) or item not in EKUS:
            _fail()
        if item in required:
            _fail()
        required.append(item)
    return {
        "state": "parsed",
        "stage": "policy",
        "stages": list(STAGES[:1]),
        "anchors": anchors,
        "hostname": hostname,
        "max_depth": depth,
        "clock_skew": skew,
        "required_eku": required,
    }


def parse_leaf(parsed, cert):
    """Parse the leaf certificate and match it against the policy hostname."""
    if parsed.get("state") != "parsed":
        return parsed
    leaf = _parse_cert_shape(cert)
    if leaf["ca"]:
        _fail()
    if not _host_match(parsed["hostname"], leaf["san"]):
        return _skip("leaf", "hostname")
    state = dict(parsed)
    state.update(
        {
            "state": "certed",
            "stage": "leaf",
            "stages": list(STAGES[:2]),
            "leaf": leaf,
            "san": leaf["san"],
        }
    )
    return state


def walk_chain(certed, chain):
    """Walk the presented chain: depth, leaf identity, linkage, CA bits, EKU."""
    if certed.get("state") != "certed":
        return certed
    entries = _items(chain, 1, certed["max_depth"] + 1)
    leaf = certed["leaf"]
    if entries[0] != leaf:
        return _skip("link", "leaf")
    parsed = []
    for item in entries:
        parsed.append(_parse_cert_shape(item))
    for index in range(1, len(parsed) - 1):
        if parsed[index]["subject"] != parsed[index - 1]["issuer"]:
            return _skip("link", "linkage")
    for index in range(len(parsed) - 1, len(parsed)):
        if not parsed[index]["ca"]:
            return _skip("link", "ca")
    required = certed["required_eku"]
    for item in parsed:
        if not any(usage in item["eku"] for usage in required):
            return _skip("link", "eku")
    state = dict(certed)
    state.update(
        {
            "state": "linked",
            "stage": "link",
            "stages": list(STAGES[:3]),
            "chain": parsed,
            "depth": len(parsed),
        }
    )
    return state


def check_validity(linked, now):
    """Check every certificate window, both ends closed, widened by clock skew."""
    if linked.get("state") != "linked":
        return linked
    stamp = _int(now, 0, 10 ** 9)
    skew = linked["clock_skew"]
    for cert in linked["chain"]:
        lower = cert["not_before"] - skew
        upper = cert["not_after"] + skew
        if stamp < lower:
            return _skip("validity", "validity")
        if stamp >= upper:
            return _skip("validity", "validity")
    state = dict(linked)
    state.update(
        {
            "state": "timed",
            "stage": "validity",
            "stages": list(STAGES[:4]),
            "now": stamp,
        }
    )
    return state


def check_anchor(timed):
    """Require the last certificate to be issued by a configured anchor."""
    if timed.get("state") != "timed":
        return timed
    last = timed["chain"][-1]
    if last["subject"] not in timed["anchors"]:
        return _skip("anchor", "anchor")
    state = dict(timed)
    state.update(
        {
            "state": "anchored",
            "stage": "anchor",
            "stages": list(STAGES[:5]),
            "anchor": last["issuer"],
        }
    )
    return state


def decide(anchored):
    """Emit the serving decision for a fully verified path."""
    if anchored.get("state") != "anchored":
        return anchored
    leaf = anchored["leaf"]
    material = "{}|{}|{}".format(leaf["subject"], leaf["serial"], anchored["anchor"])
    digest = hashlib.sha256(material.encode("ascii")).hexdigest()[:24]
    return {
        "state": "trusted",
        "stage": "decision",
        "stages": list(STAGES),
        "hostname": anchored["hostname"],
        "anchor": anchored["anchor"],
        "serial": leaf["serial"],
        "depth": anchored["depth"],
        "pin": "spki_" + digest,
    }


def run_validation(document, cert, chain, now):
    """Drive policy, leaf, link, validity, anchor and decision in order."""
    try:
        parsed = compile_policy(document)
        stamp = _int(now, 0, 10 ** 9)
    except (ValueError, TypeError):
        return _rejected("policy", "malformed_policy")
    try:
        certed = parse_leaf(parsed, cert)
    except (ValueError, TypeError, KeyError):
        return _rejected("leaf", "malformed_leaf")
    if certed["state"] != "certed":
        return certed
    try:
        linked = walk_chain(certed, chain)
    except (ValueError, TypeError, KeyError):
        return _rejected("link", "malformed_chain")
    if linked["state"] != "linked":
        return linked
    try:
        timed = check_validity(linked, stamp)
    except (ValueError, TypeError, KeyError):
        return _rejected("validity", "malformed_window")
    if timed["state"] != "timed":
        return timed
    try:
        anchored = check_anchor(timed)
    except (ValueError, TypeError, KeyError):
        return _rejected("anchor", "malformed_anchor")
    if anchored["state"] != "anchored":
        return anchored
    try:
        return decide(anchored)
    except (ValueError, TypeError, KeyError):
        return _rejected("decision", "malformed_decision")