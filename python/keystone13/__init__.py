# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Michael L. McKnight (ML), ML Innovations Research Lab
# KEYSTONE13 · contributor: Korg (AI assistant)
"""KEYSTONE13: three-layer data verification with KAGAMI editorial verdicts.

Created by Michael L. McKnight (ML) / ML Innovations Research Lab. Contributor: Korg (AI assistant).

    from keystone13 import KeystoneChain, VerificationPolicy
    chain = KeystoneChain.create(VerificationPolicy(dim=64), key=os.urandom(32))
    result = chain.ingest(vector, generation=0)
    report = chain.verify()
"""

from __future__ import annotations

__version__ = "1.0.0"
__author__ = "Michael L. McKnight (ML), ML Innovations Research Lab"

from .chain import ChainHalted, Head, IngestResult, KeystoneChain
from .decisions import ACTION_NAMES, VERDICT_NAMES, kagami_verdict, l2_gate, quarantine_route
from .policy import PolicyError, VerificationPolicy

__all__ = [
    "ACTION_NAMES", "VERDICT_NAMES", "ChainHalted", "Head", "IngestResult", "KeystoneChain", "PolicyError",
    "VerificationPolicy", "__version__", "kagami_verdict", "l2_gate", "quarantine_route",
]
