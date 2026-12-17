from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path
from dataclasses import replace

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from contracta.spec001 import _canonical, parse_contract
from contracta.spec001_crypto import verify_trailer_signature

BASE = """CONTRACT edge_reserve_guard
¶1.0 identity
├── ¶1.1 name := "edge_reserve_guard"
└── ¶1.2 class := "grid-reserve-edge"
¶2.0 evidence
├── ¶2.1 charge_wh : [0, 100000]
└── ¶2.2 reserve_wh : [0, 100000]
END CONTRACT
"""


def with_valid_trailer_hash(source: str) -> str:
    parsed = parse_contract(source)
    assert parsed.nodes and parsed.contract_id
    digest = hashlib.sha256(_canonical(parsed.nodes, parsed.contract_id)).hexdigest()
    return re.sub(
        r"(¶0\.1 hash := sha256:)[0-9a-fA-F]{64}",
        lambda match: match.group(1) + digest,
        source,
        count=1,
    )


def signed_document() -> str:
    private_key = Ed25519PrivateKey.from_private_bytes(bytes(range(32)))
    public_key = private_key.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw
    )
    fingerprint = hashlib.sha256(public_key).hexdigest()
    trailer = (
        "¶0.0 trailer\n"
        + "├── ¶0.1 hash := sha256:" + "00" * 32 + "\n"
        + "├── ¶0.2 sig := ed25519:" + "00" * 64 + "\n"
        + "├── ¶0.3 pub := ed25519:" + public_key.hex() + "\n"
        + "└── ¶0.4 key := sha256:" + fingerprint + "\n"
    )
    source = BASE.replace("END CONTRACT", trailer + "END CONTRACT")
    parsed = parse_contract(source)
    assert parsed.nodes and parsed.contract_id
    canonical = _canonical(parsed.nodes, parsed.contract_id)
    digest = hashlib.sha256(canonical).hexdigest()
    signature = private_key.sign(canonical).hex()
    source = re.sub(
        r"(¶0\.1 hash := sha256:)[0-9a-fA-F]{64}",
        lambda match: match.group(1) + digest,
        source,
        count=1,
    )
    source = re.sub(
        r"(¶0\.2 sig := ed25519:)[0-9a-fA-F]{128}",
        lambda match: match.group(1) + signature,
        source,
        count=1,
    )
    return source


def codes(source: str) -> set[str]:
    return {diagnostic.code for diagnostic in parse_contract(source).diagnostics}


def test_valid_document():
    result = parse_contract(BASE)
    assert result.ok
    assert result.contract_id == "edge_reserve_guard"
    assert len(result.digest_sha256) == 64


def test_contract_identifier_is_bound_into_digest():
    changed = BASE.replace("edge_reserve_guard", "different_contract")
    assert parse_contract(BASE).digest_sha256 != parse_contract(changed).digest_sha256


def test_bad_glyph_reports_utf8_byte_offset():
    source = BASE.replace("identity", "éidentity")
    result = parse_contract(source)
    diagnostic = next(d for d in result.diagnostics if d.code == "BAD_GLYPH")
    prefix = source.split("é", 1)[0]
    assert diagnostic.byte_offset == len(prefix.encode("utf-8"))
    assert diagnostic.line == 2


def test_forbidden_section_and_plus_minus_glyphs():
    assert "BAD_GLYPH" in codes(BASE.replace("CONTRACT edge", "§ CONTRACT edge"))
    assert "BAD_GLYPH" in codes(BASE.replace("identity", "identity ±"))


def test_malformed_path():
    assert "MALFORMED_PATH" in codes(BASE.replace("¶1.0 identity", "¶1 identity"))


def test_duplicate_path_and_gap():
    assert "DUPLICATE_PATH" in codes(
        BASE.replace("END CONTRACT", "¶2.2 duplicate\nEND CONTRACT")
    )
    assert "GAP" in codes(BASE.replace("¶2.2 reserve", "¶2.3 reserve"))
    assert "GAP" in codes(BASE.replace("¶2.1 charge", "¶2.2 charge"))


def test_connector_depth_and_parent_mismatch():
    assert "TREE_MISMATCH" in codes(BASE.replace("├── ¶1.1", "│   ├── ¶1.1"))
    wrong_parent = BASE.replace("├── ¶1.1 name", "├── ¶9.1 name")
    assert "TREE_MISMATCH" in codes(wrong_parent)


def test_free_standing_clause():
    assert "UNNUMBERED_CLAUSE" in codes(BASE.replace("END CONTRACT", "free clause\nEND CONTRACT"))


def test_dangling_operator_before_next_node_and_at_eof():
    changed = BASE.replace('├── ¶1.1 name := "edge_reserve_guard"', "├── ¶1.1 name := value +")
    assert "CONTINUATION_ERROR" in codes(changed)
    eof = BASE.replace("END CONTRACT", "¶4.0 final := value +\nEND CONTRACT")
    assert "CONTINUATION_ERROR" in codes(eof)


def test_valid_indented_continuation_is_preserved():
    source = BASE.replace(
        '├── ¶1.1 name := "edge_reserve_guard"',
        '├── ¶1.1 name := "first line\n      second line"',
    )
    result = parse_contract(source)
    assert result.ok
    assert 'first line\nsecond line' in result.nodes[1].text


def test_presentation_invariance_and_assignment_inside_string():
    a = BASE.replace("name := ", "name:= ")
    b = BASE.replace("name := ", "name := ")
    assert parse_contract(a).digest_sha256 == parse_contract(b).digest_sha256
    quoted_a = BASE.replace('"edge_reserve_guard"', '"literal := token"')
    quoted_b = BASE.replace('"edge_reserve_guard"', '"literal:= token"')
    assert parse_contract(quoted_a).digest_sha256 != parse_contract(quoted_b).digest_sha256


def test_hash_and_signature_omitted_from_canonical_identity():
    one = BASE.replace(
        "END CONTRACT",
        "¶0.0 trailer\n├── ¶0.1 hash := sha256:" + "00" * 32
        + "\n├── ¶0.2 sig := ed25519:" + "02" * 64
        + "\n├── ¶0.3 pub := ed25519:" + "00" * 32
        + "\n└── ¶0.4 key := sha256:" + hashlib.sha256(bytes(32)).hexdigest()
        + "\nEND CONTRACT",
    )
    one = with_valid_trailer_hash(one)
    two = one.replace("02" * 64, "04" * 64)
    assert parse_contract(one).ok and parse_contract(two).ok
    assert parse_contract(one).digest_sha256 == parse_contract(two).digest_sha256


def test_trailer_hash_mismatch_is_rejected():
    source = BASE.replace(
        "END CONTRACT",
        "¶0.0 trailer\n├── ¶0.1 hash := sha256:" + "00" * 32
        + "\n├── ¶0.2 sig := ed25519:" + "00" * 64
        + "\n├── ¶0.3 pub := ed25519:" + "00" * 32
        + "\n└── ¶0.4 key := sha256:" + hashlib.sha256(bytes(32)).hexdigest()
        + "\nEND CONTRACT",
    )
    valid = with_valid_trailer_hash(source)
    assert parse_contract(valid).ok
    tampered = valid.replace("sha256:" + parse_contract(valid).digest_sha256,
                             "sha256:" + "ff" * 32, 1)
    result = parse_contract(tampered)
    assert "TRAILER_HASH_MISMATCH" in {d.code for d in result.diagnostics}
    assert result.canonical_bytes is None and result.digest_sha256 is None


def test_public_key_fingerprint_mismatch():
    pub = bytes.fromhex("11" * 32)
    fingerprint = hashlib.sha256(pub).hexdigest()
    trailer = (
        f"¶0.0 trailer\n├── ¶0.1 hash := sha256:{'00' * 32}\n"
        f"├── ¶0.2 sig := ed25519:{'00' * 64}\n"
        f"├── ¶0.3 pub := ed25519:{pub.hex()}\n"
        f"└── ¶0.4 key := sha256:{fingerprint}\n"
    )
    source = BASE.replace("END CONTRACT", trailer + "END CONTRACT")
    valid_source = with_valid_trailer_hash(source)
    assert parse_contract(valid_source).ok
    bad = source.replace(fingerprint, "22" * 32)
    assert "TRAILER_KEY_FINGERPRINT" in codes(bad)


def test_incomplete_trailer_rejected():
    trailer = "¶0.0 trailer\n├── ¶0.1 hash := sha256:" + "00" * 32 + "\n"
    assert "TRAILER_FORMAT" in codes(BASE.replace("END CONTRACT", trailer + "END CONTRACT"))


def test_delimiter_and_unterminated_input_errors():
    assert "DELIMITER_ERROR" in codes(BASE.replace("END CONTRACT", "CONTRACT duplicate\nEND CONTRACT"))
    assert "DELIMITER_ERROR" in codes(BASE.replace("END CONTRACT", "END CONTRACT\nextra"))
    unterminated = BASE.replace("END CONTRACT", "").replace("¶2.2 reserve_wh : [0, 100000]", "¶2.2 reserve_wh := value +")
    assert "CONTINUATION_ERROR" in codes(unterminated)



def test_independently_generated_ed25519_signature_verifies():
    result = parse_contract(signed_document())
    assert result.ok
    assert verify_trailer_signature(result)


def test_cryptographically_invalid_signature_is_rejected():
    source = signed_document()
    tampered = re.sub(
        r"(¶0\.2 sig := ed25519:)[0-9a-fA-F]{128}",
        lambda match: match.group(1) + "00" * 64,
        source,
        count=1,
    )
    result = parse_contract(tampered)
    assert result.ok  # signature bytes are excluded from canonical identity
    assert not verify_trailer_signature(result)


def test_signature_verifier_rejects_invalid_parse_result():
    source = signed_document().replace(
        "reserve_wh : [0, 100000]", "reserve_wh : [0, 90000]"
    )
    result = parse_contract(source)
    assert not result.ok
    assert not verify_trailer_signature(result)


def test_signature_is_bound_to_public_key_identity():
    source = signed_document()
    original = parse_contract(source)
    assert original.ok and verify_trailer_signature(original)

    replacement_private = Ed25519PrivateKey.from_private_bytes(bytes(reversed(range(32))))
    replacement_public = replacement_private.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw
    )
    replacement_fingerprint = hashlib.sha256(replacement_public).hexdigest()
    changed = re.sub(
        r"(¶0\.3 pub := ed25519:)[0-9a-fA-F]{64}",
        lambda match: match.group(1) + replacement_public.hex(),
        source,
        count=1,
    )
    changed = re.sub(
        r"(¶0\.4 key := sha256:)[0-9a-fA-F]{64}",
        lambda match: match.group(1) + replacement_fingerprint,
        changed,
        count=1,
    )
    changed = with_valid_trailer_hash(changed)
    parsed_changed = parse_contract(changed)
    assert parsed_changed.ok
    assert not verify_trailer_signature(parsed_changed)


from contracta.spec001_trust import (
    TrustPolicy,
    TrustedKey,
    TrustVerdict,
    evaluate_signer_trust,
)


def _policy_for_signed_document(source: str, *, scopes=("contract.verify",), revoked=False):
    parsed = parse_contract(source)
    assert parsed.ok
    pub_node = next(node for node in parsed.nodes if node.path == (0, 3))
    pub_hex = pub_node.text.split("ed25519:", 1)[1]
    fingerprint = hashlib.sha256(bytes.fromhex(pub_hex)).hexdigest()
    return TrustPolicy(
        version="SPEC-001-TRUST/1",
        policy_id="test-policy",
        keys=(TrustedKey(fingerprint, pub_hex, tuple(scopes), revoked),),
    )


def test_trust_policy_authorizes_matching_signature_and_scope():
    source = signed_document()
    parsed = parse_contract(source)
    policy = _policy_for_signed_document(source)
    assert evaluate_signer_trust(parsed, policy, "contract.verify") is TrustVerdict.TRUSTED


def test_trust_policy_rejects_revoked_key():
    source = signed_document()
    policy = _policy_for_signed_document(source, revoked=True)
    assert evaluate_signer_trust(parse_contract(source), policy, "contract.verify") is TrustVerdict.REJECTED


def test_trust_policy_rejects_unauthorized_scope():
    source = signed_document()
    policy = _policy_for_signed_document(source, scopes=("report.sign",))
    assert evaluate_signer_trust(parse_contract(source), policy, "contract.verify") is TrustVerdict.REJECTED


def test_trust_policy_abstains_for_unknown_key_or_malformed_policy():
    source = signed_document()
    parsed = parse_contract(source)
    unknown = TrustPolicy("SPEC-001-TRUST/1", "empty", ())
    malformed = TrustPolicy("SPEC-001-TRUST/0", "bad", ())
    assert evaluate_signer_trust(parsed, unknown, "contract.verify") is TrustVerdict.ABSTAIN
    assert evaluate_signer_trust(parsed, malformed, "contract.verify") is TrustVerdict.ABSTAIN


def test_trust_policy_rejects_invalid_signature_even_for_authorized_key():
    source = signed_document()
    tampered = re.sub(
        r"(¶0\.2 sig := ed25519:)[0-9a-fA-F]{128}",
        lambda match: match.group(1) + "00" * 64,
        source,
        count=1,
    )
    policy = _policy_for_signed_document(source)
    assert evaluate_signer_trust(parse_contract(tampered), policy, "contract.verify") is TrustVerdict.REJECTED


def test_trust_policy_rejects_duplicate_fingerprints():
    source = signed_document()
    policy = _policy_for_signed_document(source)
    duplicate = TrustPolicy(policy.version, policy.policy_id, policy.keys * 2)
    assert evaluate_signer_trust(parse_contract(source), duplicate, "contract.verify") is TrustVerdict.ABSTAIN



def test_signature_verifier_recomputes_canonical_bytes_and_digest():
    result = parse_contract(signed_document())
    assert result.ok and verify_trailer_signature(result)
    assert not verify_trailer_signature(replace(result, canonical_bytes=b"forged"))
    assert not verify_trailer_signature(replace(result, digest_sha256="00" * 32))


def test_signature_verifier_rejects_forged_key_fingerprint_even_with_valid_signature():
    result = parse_contract(signed_document())
    assert result.ok
    private_key = Ed25519PrivateKey.from_private_bytes(bytes(range(32)))
    altered_nodes = tuple(
        replace(node, text="key := sha256:" + "00" * 32)
        if node.path == (0, 4) else node
        for node in result.nodes
    )
    canonical = _canonical(altered_nodes, result.contract_id)
    signature = private_key.sign(canonical).hex()
    altered_nodes = tuple(
        replace(node, text="sig := ed25519:" + signature)
        if node.path == (0, 2) else node
        for node in altered_nodes
    )
    forged = replace(
        result,
        nodes=altered_nodes,
        canonical_bytes=canonical,
        digest_sha256=hashlib.sha256(canonical).hexdigest(),
    )
    assert not verify_trailer_signature(forged)



def test_signature_verifier_rejects_duplicate_trailer_paths():
    result = parse_contract(signed_document())
    duplicate = replace(result, nodes=result.nodes + (result.nodes[-1],))
    assert not verify_trailer_signature(duplicate)


def test_trust_policy_abstains_on_unhashable_or_non_string_scopes():
    source = signed_document()
    parsed = parse_contract(source)
    pub_node = next(node for node in parsed.nodes if node.path == (0, 3))
    pub_hex = pub_node.text.split("ed25519:", 1)[1]
    fingerprint = hashlib.sha256(bytes.fromhex(pub_hex)).hexdigest()
    unhashable = TrustPolicy(
        "SPEC-001-TRUST/1", "unhashable",
        (TrustedKey(fingerprint, pub_hex, (["contract.verify"],)),),
    )
    non_string = TrustPolicy(
        "SPEC-001-TRUST/1", "non-string",
        (TrustedKey(fingerprint, pub_hex, (7,)),),
    )
    assert evaluate_signer_trust(parsed, unhashable, "contract.verify") is TrustVerdict.ABSTAIN
    assert evaluate_signer_trust(parsed, non_string, "contract.verify") is TrustVerdict.ABSTAIN


def test_trust_policy_does_not_trust_forged_parse_result():
    source = signed_document()
    parsed = parse_contract(source)
    policy = _policy_for_signed_document(source)
    forged = replace(parsed, canonical_bytes=b"forged")
    assert evaluate_signer_trust(forged, policy, "contract.verify") is TrustVerdict.REJECTED
    assert evaluate_signer_trust(None, policy, "contract.verify") is TrustVerdict.ABSTAIN



def openssl_signed_document() -> tuple[str, dict[str, object]]:
    fixture_path = Path(__file__).parent / "fixtures" / "spec001-ed25519-openssl.json"
    vector = json.loads(fixture_path.read_text(encoding="utf-8"))
    trailer = (
        "¶0.0 trailer\n"
        + "├── ¶0.1 hash := sha256:" + vector["canonical_sha256"] + "\n"
        + "├── ¶0.2 sig := ed25519:" + vector["signature_hex"] + "\n"
        + "├── ¶0.3 pub := ed25519:" + vector["public_key_hex"] + "\n"
        + "└── ¶0.4 key := sha256:" + vector["key_fingerprint_sha256"] + "\n"
    )
    return BASE.replace("END CONTRACT", trailer + "END CONTRACT"), vector


def test_openssl_generated_ed25519_fixture_verifies_against_python_reference():
    source, vector = openssl_signed_document()
    result = parse_contract(source)
    assert result.ok
    assert result.digest_sha256 == vector["canonical_sha256"]
    assert verify_trailer_signature(result)
