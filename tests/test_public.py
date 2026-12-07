"""Public acceptance tests for TLS certificate chain validation."""

from __future__ import annotations

import pytest

from chainval import (
    STAGES,
    check_anchor,
    check_validity,
    compile_policy,
    decide,
    parse_leaf,
    profile,
    run_validation,
    walk_chain,
)


def doc(**over):
    raw = {
        "anchors": ["CN=TrustAnchor"],
        "hostname": "api.example.com",
        "max_depth": 3,
        "clock_skew": 0,
        "required_eku": ["serverAuth"],
    }
    raw.update(over)
    return {"tls": raw}


def cert(**over):
    raw = {
        "subject": "CN=api",
        "issuer": "CN=ExampleIntermediate",
        "serial": "0a1b2c3d",
        "not_before": 1000,
        "not_after": 2000,
        "san": ["api.example.com", "www.example.com"],
        "eku": ["serverAuth"],
        "ca": False,
    }
    raw.update(over)
    return raw


def intermediate(**over):
    raw = {
        "subject": "CN=ExampleIntermediate",
        "issuer": "CN=ExampleRoot",
        "serial": "11223344",
        "not_before": 900,
        "not_after": 2100,
        "san": ["example.com"],
        "eku": ["serverAuth", "clientAuth"],
        "ca": True,
    }
    raw.update(over)
    return raw


def root(**over):
    raw = {
        "subject": "CN=ExampleRoot",
        "issuer": "CN=TrustAnchor",
        "serial": "55667788",
        "not_before": 800,
        "not_after": 2200,
        "san": ["anchor.example"],
        "eku": ["serverAuth"],
        "ca": True,
    }
    raw.update(over)
    return raw


def chain():
    return [cert(), intermediate(), root()]


def test_validity_edges_are_closed():
    assert profile()["stages"] == list(STAGES)
    assert run_validation(doc(), cert(), chain(), 1000)["state"] == "trusted"
    assert run_validation(doc(), cert(), chain(), 2000)["state"] == "trusted"
    late = run_validation(doc(), cert(), chain(), 2001)
    assert late["state"] == "skipped" and late["reason"] == "validity"


def test_chain_depth_is_capped():
    deep = [
        cert(),
        intermediate(subject="CN=ExampleIntermediate", issuer="CN=SecondIntermediate"),
        intermediate(subject="CN=SecondIntermediate", issuer="CN=ExampleRoot", serial="99aabbcc"),
        root(),
    ]
    state = run_validation(doc(), cert(), deep, 1000)
    assert state["state"] == "rejected" and state["stage"] == "link"


def test_wildcard_spans_exactly_one_label():
    wild = doc(hostname="a.example.com")
    wildcard_cert = cert(san=["*.example.com"])
    assert run_validation(wild, wildcard_cert, [
        wildcard_cert, intermediate(), root()
    ], 1000)["state"] == "trusted"
    deep = run_validation(doc(hostname="a.b.example.com"), cert(san=["*.example.com"]), [
        cert(san=["*.example.com"]), intermediate(), root()
    ], 1000)
    assert deep["state"] == "skipped" and deep["reason"] == "hostname"
    with pytest.raises(ValueError):
        parse_leaf(compile_policy(doc()), cert(san=["API.example.com"]))


def test_anchor_is_the_issuer_of_the_last_certificate():
    swapped = root(issuer="CN=RogueAnchor")
    state = run_validation(doc(anchors=["CN=ExampleRoot"]), cert(), [cert(), intermediate(), swapped], 1000)
    assert state["state"] == "skipped" and state["reason"] == "anchor"
    good = run_validation(
        doc(anchors=["CN=ExampleRoot"]),
        cert(),
        [cert(), intermediate(), root(issuer="CN=ExampleRoot")],
        1000,
    )
    assert good["state"] == "trusted" and good["anchor"] == "CN=ExampleRoot"


def test_linkage_and_ca_bit_hold_for_every_link():
    broken = [cert(), intermediate(issuer="CN=OtherRoot"), root(subject="CN=ExampleRoot")]
    link = run_validation(doc(), cert(), broken, 1000)
    assert link["state"] == "skipped" and link["reason"] == "linkage"
    weak = intermediate(ca=False)
    state = run_validation(doc(), cert(), [cert(), weak, root()], 1000)
    assert state["state"] == "skipped" and state["reason"] == "ca"