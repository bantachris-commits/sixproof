#!/usr/bin/env python3
"""Check the WASM ML-KEM-1024 against kyber-py, an independent FIPS 203 implementation.

    pip install kyber-py==1.2.0
    node test/kat.mjs 50 | python3 test/kat_crosscheck.py
"""
import json, sys
from kyber_py.ml_kem import ML_KEM_1024 as R

cases = json.load(sys.stdin)
for i, c in enumerate(cases):
    d, z, m = (bytes.fromhex(c[k]) for k in ("d", "z", "m"))
    ek, dk = R._keygen_internal(d, z)
    assert ek.hex() == c["ek"] and dk.hex() == c["dk"], f"case {i}: keygen differs"
    K, ct = R._encaps_internal(ek, m)
    assert ct.hex() == c["ct"] and K.hex() == c["K"], f"case {i}: encaps differs"
    assert R.decaps(dk, ct).hex() == c["K"], f"case {i}: decaps differs"
print(f"ok    kyber-py agrees byte for byte on {len(cases)} keygen + encaps + decaps cases")
