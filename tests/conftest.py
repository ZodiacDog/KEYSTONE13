# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Michael L. McKnight (ML), ML Innovations Research Lab
# KEYSTONE13 · contributor: Korg (AI assistant)
from __future__ import annotations

import os
import shutil

import pytest
from keystone13 import KeystoneChain, VerificationPolicy, bundle, flux
from keystone13.demo import build_scenario, demo_key

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
KEY = demo_key(13)


def rust_binary() -> str | None:
    env = os.environ.get("K13_RS")
    if env and os.path.isfile(env):
        return env
    for build in ("release", "debug"):
        path = os.path.join(ROOT, "rust", "target", build, "keystone13-rs")
        if os.path.isfile(path):
            return path
    return shutil.which("keystone13-rs")


def rosetta_binary() -> str | None:
    env = os.environ.get("ROSETTA")
    if env and os.path.isfile(env):
        return env
    return shutil.which("rosetta")


def require_tools() -> bool:
    return os.environ.get("K13_REQUIRE_TOOLS") == "1"


@pytest.fixture(scope="session")
def clean_chain() -> KeystoneChain:
    chain, _ = build_scenario("clean", 32, 13, KEY)
    return chain


@pytest.fixture()
def clean_value(clean_chain: KeystoneChain) -> dict:
    return flux.decode(bundle.dump_chain(clean_chain))[1]


def verdict_of(value: dict, key: bytes = KEY, **kw: object) -> object:
    return bundle.load_chain(flux.encode(value), key).verify(**kw)


def small_policy(**kw: object) -> VerificationPolicy:
    base = {"dim": 16, "baseline_blocks": 8}
    base.update(kw)
    return VerificationPolicy(**base)  # type: ignore[arg-type]
