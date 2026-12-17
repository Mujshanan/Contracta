from __future__ import annotations

import hashlib
import json
import unittest
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from contracta_v2 import (
    SIGNATURE_DOMAIN,
    ContractaV2Error, canonical_ast_bytes, core_digest, manifest_digest,
    parse_contract_body, verify_signed_contract,
)

ROOT = Path(__file__).resolve().parents[2]
GOLDEN = ROOT / "fixtures" / "v2" / "golden"


def read(name: str) -> bytes:
    return (GOLDEN / name).read_bytes()


def body_of(source: bytes) -> bytes:
    lines = source.splitlines()
    end = lines.index(b"END CONTRACTA 2")
    return b"\n".join(lines[:end + 1]) + b"\n"


class ContractaV2ParserTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.source = read("minimal.contracta")
        cls.manifest = read("minimal.manifest.json")
        cls.vectors = json.loads(read("golden-vectors.json"))
        cls.pin = cls.vectors["trust_pin"]
        cls.artifacts = {
            "proof_artifact_digest": read("proof-placeholder.txt"),
            "reference_data_digest": read("reference-placeholder.json"),
            "exam_spec_digest": read("exam-spec-placeholder.json"),
            "mandatory_profile_digest": read("mandatory-profile-placeholder.json"),
        }

    def test_signed_golden_vector_and_artifact_closure(self):
        result = verify_signed_contract(self.source, self.manifest, self.pin,
                                         artifacts=self.artifacts)
        self.assertEqual(result.canonical_bytes, read("minimal.canonical-ast.json"))
        self.assertEqual(result.digest, self.vectors["contract_digest"])
        self.assertEqual(core_digest(result.ast), self.vectors["contract_core_digest"])
        self.assertEqual(manifest_digest(self.manifest), self.vectors["manifest_digest"])
        self.assertEqual(result.fingerprint, self.pin)

    def test_ast_property_returns_copy(self):
        result = verify_signed_contract(self.source, self.manifest, self.pin)
        obj = result.ast
        obj["identity"]["contract_id"] = "tampered"
        self.assertEqual(result.ast["identity"]["contract_id"], "demo_contract")

    def test_body_parser_matches_ast_golden(self):
        ast = parse_contract_body(body_of(self.source))
        self.assertEqual(canonical_ast_bytes(ast), read("minimal.canonical-ast.json"))
        self.assertEqual(ast["rules"][-1]["verdict"], "ABSTAIN")

    def test_unknown_field_reference_rejected(self):
        bad = body_of(self.source).replace(b"curr_norm <= 100", b"missing <= 100")
        with self.assertRaises(ContractaV2Error) as ctx:
            parse_contract_body(bad)
        self.assertEqual(ctx.exception.code, "STATIC_VALIDATION")

    def test_duplicate_field_rejected(self):
        body = body_of(self.source)
        line = b"1 field: curr_norm type: nat unit: count lower: 0 upper: 1000000 source: solver freshness_ms: 1000 uncertainty: exact"
        bad = body.replace(line, line + b"\n2 " + line[2:])
        with self.assertRaises(ContractaV2Error):
            parse_contract_body(bad)

    def test_reversed_bounds_and_noncanonical_integer_rejected(self):
        body = body_of(self.source)
        for bad in (body.replace(b"lower: 0 upper: 1000000", b"lower: 9 upper: 2"),
                    body.replace(b"upper: 1000000", b"upper: 01000000")):
            with self.assertRaises(ContractaV2Error):
                parse_contract_body(bad)

    def test_missing_or_nonfinal_default_rejected(self):
        body = body_of(self.source)
        missing = body.replace(b"2 clause: default verdict: ABSTAIN when: default\n", b"")
        nonfinal = body.replace(
            b"1 clause: pass_small verdict: PASS when: curr_norm <= 100\n"
            b"2 clause: default verdict: ABSTAIN when: default",
            b"1 clause: default verdict: ABSTAIN when: default\n"
            b"2 clause: pass_small verdict: PASS when: curr_norm <= 100")
        for bad in (missing, nonfinal):
            with self.assertRaises(ContractaV2Error):
                parse_contract_body(bad)

    def test_unicode_crlf_blank_and_limits_rejected(self):
        body = body_of(self.source)
        candidates = (
            body.replace(b"demo_contract", "demο_contract".encode()),
            body.replace(b"demo_contract", b"demo_\xe2\x80\xaecontract"),
            body.replace(b"\n", b"\r\n"),
            body.replace(b"[evidence]\n", b"[evidence]\n\n"),
            b" " * 65537,
        )
        for bad in candidates:
            with self.subTest():
                with self.assertRaises(ContractaV2Error):
                    parse_contract_body(bad)

    def test_note_is_excluded_from_semantic_ast(self):
        body = body_of(self.source)
        with_note = body.replace(b"-- end guarantees --",
                                  b"2 note: reviewed by independent engineer\n-- end guarantees --")
        self.assertEqual(canonical_ast_bytes(parse_contract_body(body)),
                         canonical_ast_bytes(parse_contract_body(with_note)))

    def test_manifest_duplicate_noncanonical_and_schema_rejected(self):
        bad_manifests = (b'{"generator":"a","generator":"b"}',
                         b'{ "not": "canonical" }', self.manifest + b"\n")
        for bad in bad_manifests:
            with self.assertRaises(ContractaV2Error):
                verify_signed_contract(self.source, bad, self.pin)

    def test_manifest_and_artifact_mutations_rejected(self):
        changed_manifest = self.manifest.replace(b"fixture_generator", b"other_generator")
        with self.assertRaises(ContractaV2Error):
            verify_signed_contract(self.source, changed_manifest, self.pin)
        changed_artifacts = dict(self.artifacts)
        changed_artifacts["proof_artifact_digest"] += b"tamper"
        with self.assertRaises(ContractaV2Error):
            verify_signed_contract(self.source, self.manifest, self.pin,
                                   artifacts=changed_artifacts)

    def test_signature_digest_key_and_trust_pin_mutations_rejected(self):
        changes = (
            self.source.replace(b"sig: ed25519:", b"sig: ed25519:0", 1),
            self.source.replace(b"hash: sha256:5682", b"hash: sha256:0682", 1),
            self.source.replace(b"key: sha256:52ab", b"key: sha256:02ab", 1),
        )
        for bad in changes:
            with self.assertRaises(ContractaV2Error):
                verify_signed_contract(bad, self.manifest, self.pin)
        with self.assertRaises(ContractaV2Error):
            verify_signed_contract(self.source, self.manifest, "sha256:" + "0" * 64)


    def test_line_limit_and_non_string_manifest_fields_rejected(self):
        body = body_of(self.source)
        oversized = body.replace(
            b"1 requirement: deterministic_evaluator mandatory: true",
            b"1 note: " + b"x" * 390,
        )
        with self.assertRaises(ContractaV2Error) as ctx:
            parse_contract_body(oversized)
        self.assertEqual(ctx.exception.code, "INPUT_LIMIT")
        non_string = self.manifest.replace(
            b'"generator":"fixture_generator"', b'"generator":1'
        )
        with self.assertRaises(ContractaV2Error):
            verify_signed_contract(self.source, non_string, self.pin)


    def test_attack_catalog_error_classification(self):
        body = body_of(self.source)
        cases = {
            "duplicate_clause_number": (
                body.replace(b"2 clause: default", b"1 clause: default"),
                "GRAMMAR_DUPLICATE",
            ),
            "out_of_sequence_clause_number": (
                body.replace(b"2 clause: default", b"3 clause: default"),
                "GRAMMAR_SEQUENCE",
            ),
            "missing_default": (
                b"\n".join(
                    line for line in body.splitlines()
                    if b"clause: default verdict: ABSTAIN when: default" not in line
                ) + b"\n",
                "STATIC_VALIDATION",
            ),
            "negative_evidence_bound": (
                body.replace(b"lower: 0 upper: 1000000", b"lower: -1 upper: 1000000"),
                "STATIC_VALIDATION",
            ),
        }
        for name, (mutated, expected) in cases.items():
            with self.subTest(name=name):
                with self.assertRaises(ContractaV2Error) as ctx:
                    parse_contract_body(mutated)
                self.assertEqual(ctx.exception.code, expected)

    def test_parser_attack_catalog_lexical_and_structure_vectors(self):
        catalog = json.loads((ROOT / "fixtures" / "v2" / "parser-attack-catalog.json").read_bytes())
        nested_clause = next(case for case in catalog["permanent_cases"] if case["id"] == "AT-03")
        self.assertEqual(nested_clause["expected"], "GRAMMAR_RULE")
        body = body_of(self.source)
        vectors = [
            ("AT-01 long_line", body.replace(
                b"1 requirement: deterministic_evaluator mandatory: true",
                b"1 note: " + b"x" * 390), "INPUT_LIMIT"),
            ("AT-03 nested_clause", body.replace(
                b"1 clause: pass_small verdict: PASS when: curr_norm <= 100",
                b"1 clause: nested 1 clause: pass_small verdict: PASS when: curr_norm <= 100"),
             "GRAMMAR_RULE"),
            ("AT-06 homoglyph", body.replace(b"demo_contract", "demο_contract".encode()),
             "LEXICAL_ASCII"),
            ("AT-07 forbidden_tab", body.replace(b"1 id:", b"1" + bytes([9]) + b"id:"),
             "LEXICAL_FORBIDDEN"),
            ("AT-08 hidden_unicode", body.replace(b"1 id:", b"1 " + "\u200e".encode() + b"id:"),
             "LEXICAL_ASCII"),
            ("AT-09 mixed_line_endings", body.replace(b"\n", b"\r\n"),
             "LINE_ENDING"),
            ("AT-11 unicode_digits", body.replace(b"1 id:", "١ id:".encode()),
             "LEXICAL_ASCII"),
            ("AT-12 empty_section", body.replace(
                b"1 max_steps: 1\n-- end loop --",
                b"-- end loop --"), "GRAMMAR_SECTION"),
            ("AT-13 sixth_section", body.replace(
                b"END CONTRACTA 2\n", b"[extra]\n1 x: y\n-- end extra --\nEND CONTRACTA 2\n"),
             "GRAMMAR_SECTION"),
            ("AT-14 nul_control", body.replace(b"1 id:", b"1" + bytes([0]) + b"id:"),
             "LEXICAL_FORBIDDEN"),
            ("AT-16 oversized_document", b" " * 65537,
             "INPUT_LIMIT"),
        ]
        for name, mutated, expected in vectors:
            with self.subTest(name=name):
                with self.assertRaises(ContractaV2Error) as ctx:
                    parse_contract_body(mutated)
                self.assertEqual(ctx.exception.code, expected)

    def test_signed_trailer_attack_vectors(self):
        duplicate_trailer = self.source + b"hash: sha256:" + b"0" * 64 + b"\n"
        bad_digest = self.source.replace(
            b"hash: sha256:5682", b"hash: md5:5682", 1)
        bad_signature = self.source.replace(
            b"sig: ed25519:", b"sig: ed25519:00", 1)
        for name, mutated, expected in (
            ("AT-04 content_after_end", duplicate_trailer, "TRAILER_SHAPE"),
            ("AT-10 duplicate_trailer", duplicate_trailer, "TRAILER_SHAPE"),
            ("AT-17 invalid_digest", bad_digest, "TRAILER_ENCODING"),
            ("AT-18 invalid_signature_length", bad_signature, "TRAILER_ENCODING"),
        ):
            with self.subTest(name=name):
                with self.assertRaises(ContractaV2Error) as ctx:
                    verify_signed_contract(mutated, self.manifest, self.pin)
                self.assertEqual(ctx.exception.code, expected)

    def test_api_boundary_rejects_non_bytes_source(self):
        with self.assertRaises(ContractaV2Error) as ctx:
            parse_contract_body("not bytes")  # type: ignore[arg-type]
        self.assertEqual(ctx.exception.code, "INPUT_ENCODING")

    def test_remaining_parser_and_integrity_attack_vectors(self):
        body = body_of(self.source)
        duplicate_evidence = body.replace(
            b"1 field: curr_norm type: nat unit: count lower: 0 upper: 1000000 source: solver freshness_ms: 1000 uncertainty: exact",
            b"1 field: curr_norm type: nat unit: count lower: 0 upper: 1000000 source: solver freshness_ms: 1000 uncertainty: exact"
            b"\n2 field: curr_norm type: nat unit: count lower: 0 upper: 1000000 source: solver freshness_ms: 1000 uncertainty: exact",
        )
        multiple_defaults = body.replace(
            b"2 clause: default verdict: ABSTAIN when: default",
            b"2 clause: default verdict: ABSTAIN when: default\n"
            b"3 clause: default verdict: ABSTAIN when: default",
        )
        unsupported_operator = body.replace(b"curr_norm <= 100", b"curr_norm != 100")
        vectors = (
            ("AT-21 unsupported_operator", unsupported_operator, "GRAMMAR_RULE"),
            ("AT-22 missing_default", body.replace(
                b"2 clause: default verdict: ABSTAIN when: default\n", b""),
             "STATIC_VALIDATION"),
            ("AT-23 multiple_defaults", multiple_defaults, "STATIC_VALIDATION"),
            ("AT-25 duplicate_identifier", duplicate_evidence, "GRAMMAR_DUPLICATE"),
        )
        for name, mutated, expected in vectors:
            with self.subTest(name=name):
                with self.assertRaises(ContractaV2Error) as ctx:
                    parse_contract_body(mutated)
                self.assertEqual(ctx.exception.code, expected)

        with self.subTest(name="AT-15 lone_surrogate_api_boundary"):
            with self.assertRaises(ContractaV2Error) as ctx:
                parse_contract_body("\ud800")  # type: ignore[arg-type]
            self.assertEqual(ctx.exception.code, "INPUT_ENCODING")

        with self.subTest(name="AT-19 untrusted_fingerprint"):
            valid = verify_signed_contract(self.source, self.manifest, self.pin)
            foreign_key = Ed25519PrivateKey.generate()
            foreign_public = foreign_key.public_key().public_bytes(
                Encoding.Raw, PublicFormat.Raw
            )
            foreign_fingerprint = hashlib.sha256(foreign_public).hexdigest()
            message = (
                SIGNATURE_DOMAIN
                + valid.digest.removeprefix("sha256:").encode("ascii")
                + b"\n"
                + valid.signer_id.encode("ascii")
            )
            foreign_signature = foreign_key.sign(message).hex()
            lines = self.source.decode("ascii").splitlines()
            lines[-3] = "sig: ed25519:" + foreign_signature
            lines[-2] = "pub: ed25519:" + foreign_public.hex()
            lines[-1] = "key: sha256:" + foreign_fingerprint
            forged = ("\n".join(lines) + "\n").encode("ascii")
            with self.assertRaises(ContractaV2Error) as ctx:
                verify_signed_contract(forged, self.manifest, self.pin)
            self.assertEqual(ctx.exception.code, "FINGERPRINT_MISMATCH")

        with self.subTest(name="AT-26 signed_ast_substitution"):
            substituted = self.source.replace(b"curr_norm <= 100", b"curr_norm <= 99")
            with self.assertRaises(ContractaV2Error) as ctx:
                verify_signed_contract(substituted, self.manifest, self.pin)
            self.assertEqual(ctx.exception.code, "DIGEST_MISMATCH")

    def test_nested_verified_ast_mutation_does_not_escape_copy(self):
        result = verify_signed_contract(self.source, self.manifest, self.pin)
        candidate = result.ast
        candidate["rules"][0]["condition"]["value"] = 999999
        candidate["evidence"][0]["upper"] = 0
        self.assertEqual(result.ast["rules"][0]["condition"]["value"], 100)
        self.assertEqual(result.ast["evidence"][0]["upper"], 1000000)

    def test_incomplete_artifact_bundle_rejected(self):
        with self.assertRaises(ContractaV2Error):
            verify_signed_contract(self.source, self.manifest, self.pin,
                                   artifacts={"proof_artifact_digest": self.artifacts["proof_artifact_digest"]})


    def test_shared_rejection_vectors_match_protocol_categories(self):
        vectors = json.loads(read("rejection-vectors.json"))
        self.assertEqual(vectors["profile"], "contracta.v2.rejection-vectors")
        self.assertEqual(len(vectors["vectors"]), 21)
        body = body_of(self.source)
        for vector in vectors["vectors"]:
            with self.subTest(vector=vector["id"]):
                mutated = body.decode("ascii")
                if vector["operation"] == "replace":
                    self.assertIn(vector["from"], mutated)
                    mutated = mutated.replace(vector["from"], vector["to"], 1)
                elif vector["operation"] == "remove":
                    self.assertIn(vector["from"], mutated)
                    mutated = mutated.replace(vector["from"], "", 1)
                else:
                    self.fail("unsupported shared fixture operation")
                with self.assertRaises(ContractaV2Error) as ctx:
                    parse_contract_body(mutated.encode("ascii"))
                self.assertEqual(ctx.exception.code, vector["expected_code"])


    def test_shared_signed_rejection_vectors_match_protocol_categories(self):
        vectors = json.loads(read("signed-rejection-vectors.json"))
        self.assertEqual(vectors["profile"], "contracta.v2.signed-rejection-vectors")
        source = self.source
        manifest = self.manifest
        pin = self.pin
        for vector in vectors["vectors"]:
            with self.subTest(vector=vector["id"]):
                target = vector["target"]
                operation = vector["operation"]
                if target == "source":
                    value = source.decode("ascii")
                elif target == "manifest":
                    value = manifest.decode("ascii")
                elif target == "trust_pin":
                    value = pin
                else:
                    self.fail(f"unsupported target: {target}")
                if operation == "replace":
                    self.assertIn(vector["from"], value)
                    value = value.replace(vector["from"], vector["to"], 1)
                elif operation == "append":
                    value += vector["to"]
                else:
                    self.fail(f"unsupported operation: {operation}")
                candidate_source = value.encode("ascii") if target == "source" else source
                candidate_manifest = value.encode("ascii") if target == "manifest" else manifest
                candidate_pin = value if target == "trust_pin" else pin
                with self.assertRaises(ContractaV2Error) as ctx:
                    verify_signed_contract(candidate_source, candidate_manifest, candidate_pin)
                self.assertEqual(ctx.exception.code, vector["expected_code"])


    def test_shared_manifest_rejection_vectors_match_rust_categories(self):
        vectors = json.loads(read("manifest-rejection-vectors.json"))
        self.assertEqual(vectors["profile"], "contracta.v2.manifest-rejection-vectors")
        for vector in vectors["vectors"]:
            with self.subTest(vector=vector["id"]):
                candidate = self.manifest.decode("ascii")
                if vector["operation"] == "replace":
                    self.assertIn(vector["from"], candidate)
                    candidate = candidate.replace(vector["from"], vector["to"], 1)
                elif vector["operation"] == "append":
                    candidate += vector["to"]
                else:
                    self.fail(f"unsupported operation: {vector['operation']}")
                with self.assertRaises(ContractaV2Error) as ctx:
                    verify_signed_contract(self.source, candidate.encode("ascii"), self.pin)
                self.assertEqual(ctx.exception.code, vector["expected_code"])


    def test_shared_seeded_boundary_corpus_matches_protocol_categories(self):
        vectors = json.loads(read("seeded-boundary-vectors.json"))
        self.assertEqual(vectors["profile"], "contracta.v2.seeded-boundary-vectors")
        self.assertEqual(vectors["generator"], "xorshift32")
        self.assertEqual(vectors["seed"], 1831565813)

        state = vectors["seed"]
        def next_u32():
            nonlocal state
            state ^= (state << 13) & 0xffffffff
            state ^= state >> 17
            state ^= (state << 5) & 0xffffffff
            state &= 0xffffffff
            return state
        generated_documents = [65537 + (next_u32() % 256) for _ in range(8)]
        generated_signatures = [120 + (next_u32() % 17) for _ in range(12)]
        self.assertEqual(vectors["document_lengths"], generated_documents)
        self.assertEqual(vectors["signature_hex_lengths"], generated_signatures)
        generated_bad_chars = [
            "ghijklmnopqrstuvwxyz"[next_u32() % 20] for _ in range(8)
        ]
        self.assertEqual(vectors["manifest_digest_bad_chars"], generated_bad_chars)

        for length in vectors["document_lengths"]:
            with self.subTest(document_length=length):
                with self.assertRaises(ContractaV2Error) as ctx:
                    parse_contract_body(b"x" * length)
                self.assertEqual(ctx.exception.code, "INPUT_LIMIT")

        marker = b"sig: ed25519:"
        for length, expected_code in zip(
            vectors["signature_hex_lengths"], vectors["signature_expected_codes"]
        ):
            with self.subTest(signature_hex_length=length):
                lines = self.source.splitlines()
                index = next(i for i, line in enumerate(lines) if line.startswith(marker))
                lines[index] = marker + (b"0" * length)
                mutated = b"\n".join(lines) + b"\n"
                with self.assertRaises(ContractaV2Error) as ctx:
                    verify_signed_contract(mutated, self.manifest, self.pin)
                self.assertEqual(ctx.exception.code, expected_code)

        for bad_char in vectors["manifest_digest_bad_chars"]:
            with self.subTest(manifest_digest_bad_char=bad_char):
                manifest_text = self.manifest.decode("ascii")
                digest_start = manifest_text.index("sha256:") + len("sha256:")
                mutated_manifest = (
                    manifest_text[:digest_start] + bad_char + manifest_text[digest_start + 1:]
                ).encode("ascii")
                with self.assertRaises(ContractaV2Error) as ctx:
                    verify_signed_contract(self.source, mutated_manifest, self.pin)
                self.assertEqual(ctx.exception.code, "STATIC_VALIDATION")


if __name__ == "__main__":
    unittest.main()
