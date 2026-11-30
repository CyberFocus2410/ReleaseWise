"""Integration test for FX-1: live ClamAV in-memory EICAR detection."""

from __future__ import annotations

import os

from appready_worker.av import ClamAvTcpScanner


def test_fx1_live_clamav_eicar_from_memory() -> None:
    host = os.environ.get("APPREADY_AV_HOST", "127.0.0.1")
    port = int(os.environ.get("APPREADY_AV_PORT", "3310"))
    av = ClamAvTcpScanner(host=host, port=port)
    # Build EICAR in memory by concatenation so host AV never flags source file on disk
    eicar = (
        b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$"
        + b"EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
    )
    res = av.scan_bytes(eicar)
    assert not res.clean
    assert res.signature and "eicar" in res.signature.lower()

    clean_res = av.scan_bytes(b"PK\x03\x04clean-payload")
    assert clean_res.clean
