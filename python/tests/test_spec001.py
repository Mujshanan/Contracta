from __future__ import annotations
import hashlib
from contracta.spec001 import parse_contract

BASE = """CONTRACT edge_reserve_guard
¶1.0 identity
├── ¶1.1 name := "edge_reserve_guard"
└── ¶1.2 class := "grid-reserve-edge"
¶2.0 evidence
├── ¶2.1 charge_wh : [0, 100000]
└── ¶2.2 reserve_wh : [0, 100000]
END CONTRACT
"""
def codes(s): return {d.code for d in parse_contract(s).diagnostics}

def test_valid_document():
    r=parse_contract(BASE)
    assert r.ok and r.contract_id=="edge_reserve_guard" and len(r.digest_sha256)==64

def test_bad_glyphs():
    assert "BAD_GLYPH" in codes(BASE.replace("CONTRACT edge","§ CONTRACT edge"))
    assert "BAD_GLYPH" in codes(BASE.replace("identity","identity ±"))

def test_duplicate_and_gap():
    assert "DUPLICATE_PATH" in codes(BASE.replace("END CONTRACT","¶2.2 duplicate\nEND CONTRACT"))
    assert "GAP" in codes(BASE.replace("¶2.2 reserve","¶2.3 reserve"))

def test_tree_mismatch_and_free_clause():
    assert "TREE_MISMATCH" in codes(BASE.replace("├── ¶1.1","│   ├── ¶1.1"))
    assert "UNNUMBERED_CLAUSE" in codes(BASE.replace("END CONTRACT","free clause\nEND CONTRACT"))

def test_dangling_operator():
    assert "CONTINUATION_ERROR" in codes(BASE.replace('"edge_reserve_guard"','value +'))

def test_presentation_invariance():
    a=parse_contract(BASE)
    b=parse_contract(BASE.replace("¶1.0 identity","\n│\n¶1.0   identity"))
    assert a.digest_sha256==b.digest_sha256

def test_signature_byte_length():
    good=BASE.replace("END CONTRACT","¶0.2 sig := ed25519:"+"00"*64+"\nEND CONTRACT")
    bad=BASE.replace("END CONTRACT","¶0.2 sig := ed25519:"+"00"*32+"\nEND CONTRACT")
    assert parse_contract(good).ok
    assert "TRAILER_FORMAT" in codes(bad)

def test_public_key_fingerprint():
    pub=bytes.fromhex("11"*32); fp=hashlib.sha256(pub).hexdigest()
    trailer=f"¶0.3 pub := ed25519:{pub.hex()}\n¶0.4 key := sha256:{fp}\n"
    good=parse_contract(BASE.replace("END CONTRACT",trailer+"END CONTRACT"))
    bad=parse_contract(BASE.replace("END CONTRACT",trailer.replace(fp,"22"*32)+"END CONTRACT"))
    assert good.ok and "TRAILER_KEY_FINGERPRINT" in {d.code for d in bad.diagnostics}

def test_hash_and_signature_omitted_but_pub_bound():
    one=BASE.replace("END CONTRACT","¶0.1 hash := sha256:"+"01"*32+"\n¶0.2 sig := ed25519:"+"02"*64+"\nEND CONTRACT")
    two=BASE.replace("END CONTRACT","¶0.1 hash := sha256:"+"03"*32+"\n¶0.2 sig := ed25519:"+"04"*64+"\nEND CONTRACT")
    assert parse_contract(one).digest_sha256==parse_contract(two).digest_sha256
