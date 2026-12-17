use contracta_core::parse_contract;
use serde_json::Value;
use std::fs;

#[test]
fn golden_vector_file_loads_and_has_expected_version() {
    let bytes = fs::read("../../fixtures/v1/golden-vectors.json")
        .expect("golden vector fixture should be present");
    let value: Value = serde_json::from_slice(&bytes).expect("fixture must be valid JSON");
    assert_eq!(value["schema_version"], 1);
    assert!(value["vectors"].as_array().is_some());
}

#[test]
fn golden_contract_vectors_are_accepted_or_rejected_as_expected() {
    let bytes = fs::read("../../fixtures/v1/golden-vectors.json")
        .expect("golden vector fixture should be present");
    let root: Value = serde_json::from_slice(&bytes).expect("fixture must be valid JSON");

    for vector in root["vectors"].as_array().unwrap() {
        if let Some(contract) = vector.get("contract") {
            let encoded = serde_json::to_vec(contract).unwrap();
            assert!(parse_contract(&encoded).is_ok(), "{}", vector["id"]);
        }
        if let Some(fragment) = vector.get("contract_fragment") {
            let id = vector["id"].as_str().unwrap();
            let contract = serde_json::json!({
                "id": id,
                "version": 1,
                "rules": [{"name":"fragment","pred":fragment}]
            });
            let encoded = serde_json::to_vec(&contract).unwrap();
            let result = parse_contract(&encoded);
            match vector["expected_static_validity"].as_str() {
                Some("INVALID") => assert!(result.is_err(), "{id}"),
                _ => {
                    if id == "large-integer-exact-product" {
                        assert!(result.is_ok(), "{id}");
                    }
                }
            }
        }
    }
}


#[test]
fn rust_json_canonicalization_matches_shared_v2_ast_fixture() {
    let root = "../../fixtures/v2/golden";
    let ast_bytes = fs::read(format!("{root}/minimal.canonical-ast.json"))
        .expect("shared v2 canonical AST fixture should be present");
    let ast: Value = serde_json::from_slice(&ast_bytes)
        .expect("shared v2 canonical AST must be valid JSON");
    let rust_canonical = serde_json::to_vec(&ast)
        .expect("Rust must serialize the shared AST");
    assert_eq!(
        rust_canonical,
        ast_bytes,
        "Rust canonical JSON bytes must match the shared Python v2 golden AST"
    );

    let manifest_bytes = fs::read(format!("{root}/minimal.manifest.json"))
        .expect("shared v2 manifest fixture should be present");
    let manifest: Value = serde_json::from_slice(&manifest_bytes)
        .expect("shared v2 manifest must be valid JSON");
    assert_eq!(
        serde_json::to_vec(&manifest).unwrap(),
        manifest_bytes,
        "Rust canonical JSON bytes must match the shared v2 manifest"
    );

    let vectors_bytes = fs::read(format!("{root}/golden-vectors.json"))
        .expect("shared v2 vector descriptor should be present");
    let vectors: Value = serde_json::from_slice(&vectors_bytes)
        .expect("shared v2 vector descriptor must be valid JSON");
    assert_eq!(vectors["profile"], "contracta.v2.golden-vectors");
    assert_eq!(vectors["version"], 1);
    assert_eq!(vectors["canonical_ast_file"], "minimal.canonical-ast.json");
    assert_eq!(vectors["manifest_file"], "minimal.manifest.json");
    assert_eq!(ast["protocol"], "contracta");
    assert_eq!(ast["version"], 2);
    assert_eq!(ast["rules"].as_array().unwrap().last().unwrap()["verdict"], "ABSTAIN");
}


#[test]
fn rust_v2_parser_matches_python_canonical_ast_fixture() {
    let root = "../../fixtures/v2/golden";
    let source = fs::read(format!("{root}/minimal.contracta")).unwrap();
    let marker = b"END CONTRACTA 2\n";
    let end = source.windows(marker.len()).position(|w| w == marker)
        .expect("signed source must contain body terminator") + marker.len();
    let body = &source[..end];
    let ast = contracta_core::v2::parse_contract_body(body)
        .expect("Rust v2 parser must accept the shared signed fixture body");
    let rust_bytes = contracta_core::v2::canonical_ast_bytes(&ast).unwrap();
    let expected = fs::read(format!("{root}/minimal.canonical-ast.json")).unwrap();
    assert_eq!(rust_bytes, expected, "Python and Rust canonical AST bytes must match");
}

#[test]
fn rust_v2_parser_matches_shared_rejection_categories() {
    let root = "../../fixtures/v2/golden";
    let source = fs::read(format!("{root}/minimal.contracta")).unwrap();
    let marker = b"END CONTRACTA 2\n";
    let end = source.windows(marker.len()).position(|w| w == marker).unwrap() + marker.len();
    let body = source[..end].to_vec();

    let cases: Vec<(&str, Vec<u8>, &str)> = vec![
        ("duplicate_clause_number", body.clone(), "GRAMMAR_DUPLICATE"),
        ("missing_default",
         String::from_utf8(body.clone()).unwrap()
             .replace("2 clause: default verdict: ABSTAIN when: default\n", "").into_bytes(),
         "STATIC_VALIDATION"),
        ("negative_bound",
         String::from_utf8(body.clone()).unwrap()
             .replace("lower: 0 upper: 1000000", "lower: -1 upper: 1000000").into_bytes(),
         "STATIC_VALIDATION"),
        ("nonfinal_default",
         String::from_utf8(body.clone()).unwrap()
             .replace("1 clause: pass_small verdict: PASS when: curr_norm <= 100\n2 clause: default verdict: ABSTAIN when: default",
                      "1 clause: default verdict: ABSTAIN when: default\n2 clause: pass_small verdict: PASS when: curr_norm <= 100")
             .into_bytes(),
         "STATIC_VALIDATION"),
    ];
    for (name, mutated, expected_code) in cases {
        if name == "duplicate_clause_number" {
            let mut duplicate = body.clone();
            let from = b"2 clause: default";
            let to = b"1 clause: default";
            let pos = duplicate.windows(from.len()).position(|w| w == from).unwrap();
            duplicate.splice(pos..pos + from.len(), to.iter().copied());
            let error = contracta_core::v2::parse_contract_body(&duplicate).unwrap_err();
            assert_eq!(error.code, expected_code, "{name}");
        } else {
            let error = contracta_core::v2::parse_contract_body(&mutated).unwrap_err();
            assert_eq!(error.code, expected_code, "{name}");
        }
    }
}


#[test]
fn rust_v2_parser_consumes_same_shared_rejection_vectors_as_python() {
    let root = "../../fixtures/v2/golden";
    let source = fs::read(format!("{root}/minimal.contracta")).unwrap();
    let marker = b"END CONTRACTA 2\n";
    let end = source.windows(marker.len()).position(|w| w == marker).unwrap() + marker.len();
    let body = String::from_utf8(source[..end].to_vec()).unwrap();
    let vectors_bytes = fs::read(format!("{root}/rejection-vectors.json")).unwrap();
    let vectors: Value = serde_json::from_slice(&vectors_bytes).unwrap();
    assert_eq!(vectors["profile"], "contracta.v2.rejection-vectors");

    for vector in vectors["vectors"].as_array().unwrap() {
        let id = vector["id"].as_str().unwrap();
        let operation = vector["operation"].as_str().unwrap();
        let from = vector["from"].as_str().unwrap();
        let mut mutated = body.clone();
        match operation {
            "replace" => {
                assert!(mutated.contains(from), "fixture source missing token for {id}");
                mutated = mutated.replacen(from, vector["to"].as_str().unwrap(), 1);
            }
            "remove" => {
                assert!(mutated.contains(from), "fixture source missing token for {id}");
                mutated = mutated.replacen(from, "", 1);
            }
            other => panic!("unsupported shared vector operation: {other}"),
        }
        let error = contracta_core::v2::parse_contract_body(mutated.as_bytes())
            .expect_err("negative shared fixture must be rejected");
        assert_eq!(error.code, vector["expected_code"].as_str().unwrap(), "{id}: {error}");
    }
}


#[test]
fn rust_v2_verifies_shared_signed_contract_manifest_and_external_trust_pin() {
    use std::collections::BTreeMap;
    let root = "../../fixtures/v2/golden";
    let source = fs::read(format!("{root}/minimal.contracta")).unwrap();
    let manifest = fs::read(format!("{root}/minimal.manifest.json")).unwrap();
    let vectors: Value = serde_json::from_slice(
        &fs::read(format!("{root}/golden-vectors.json")).unwrap()
    ).unwrap();
    let pin = vectors["trust_pin"].as_str().unwrap();

    let verified = contracta_core::v2::verify_signed_contract(
        &source, &manifest, pin, None
    ).expect("Rust must verify the shared Ed25519-signed v2 fixture");
    assert_eq!(verified.digest, vectors["contract_digest"].as_str().unwrap());
    assert_eq!(verified.manifest_digest, vectors["manifest_digest"].as_str().unwrap());
    assert_eq!(verified.fingerprint, pin);
    assert_eq!(
        verified.canonical_bytes(),
        fs::read(format!("{root}/minimal.canonical-ast.json")).unwrap()
    );
    assert_eq!(
        contracta_core::v2::core_digest(&verified.ast().unwrap()).unwrap(),
        vectors["contract_core_digest"].as_str().unwrap()
    );

    let mut artifacts = BTreeMap::new();
    for key in [
        "proof_artifact_digest", "reference_data_digest",
        "exam_spec_digest", "mandatory_profile_digest",
    ] {
        let filename = match key {
            "proof_artifact_digest" => "proof-placeholder.txt",
            "reference_data_digest" => "reference-placeholder.json",
            "exam_spec_digest" => "exam-spec-placeholder.json",
            "mandatory_profile_digest" => "mandatory-profile-placeholder.json",
            _ => unreachable!(),
        };
        artifacts.insert(key.to_string(), fs::read(format!("{root}/{filename}")).unwrap());
    }
    contracta_core::v2::verify_signed_contract(
        &source, &manifest, pin, Some(&artifacts)
    ).expect("all four manifest artifacts must verify");

    let mut bad_artifacts = artifacts.clone();
    bad_artifacts.get_mut("proof_artifact_digest").unwrap().push(b'!');
    let error = contracta_core::v2::verify_signed_contract(
        &source, &manifest, pin, Some(&bad_artifacts)
    ).unwrap_err();
    assert_eq!(error.code, "DIGEST_MISMATCH");

    let error = contracta_core::v2::verify_signed_contract(
        &source, &manifest, "sha256:0000000000000000000000000000000000000000000000000000000000000000", None
    ).unwrap_err();
    assert_eq!(error.code, "FINGERPRINT_MISMATCH");

    let original_generator = b"fixture_generator";
    let changed_generator = b"changed_generator";
    assert_eq!(original_generator.len(), changed_generator.len());
    let changed_manifest = manifest.windows(original_generator.len())
        .position(|w| w == original_generator).unwrap();
    let mut mutated_manifest = manifest.clone();
    mutated_manifest[changed_manifest..changed_manifest + original_generator.len()]
        .copy_from_slice(changed_generator);
    let error = contracta_core::v2::verify_signed_contract(
        &source, &mutated_manifest, pin, None
    ).unwrap_err();
    assert_eq!(error.code, "DIGEST_MISMATCH");
}

#[test]
fn rust_v2_signed_contract_rejects_signature_and_trailer_mutations() {
    let root = "../../fixtures/v2/golden";
    let source = fs::read(format!("{root}/minimal.contracta")).unwrap();
    let manifest = fs::read(format!("{root}/minimal.manifest.json")).unwrap();
    let vectors: Value = serde_json::from_slice(
        &fs::read(format!("{root}/golden-vectors.json")).unwrap()
    ).unwrap();
    let pin = vectors["trust_pin"].as_str().unwrap();

    let mut bad_signature = source.clone();
    let sig_marker = b"sig: ed25519:";
    let pos = bad_signature.windows(sig_marker.len()).position(|w| w == sig_marker).unwrap()
        + sig_marker.len();
    bad_signature[pos] = if bad_signature[pos] == b'0' { b'1' } else { b'0' };
    let error = contracta_core::v2::verify_signed_contract(
        &bad_signature, &manifest, pin, None
    ).unwrap_err();
    assert_eq!(error.code, "SIGNATURE_INVALID");

    let mut bad_hash = source.clone();
    let hash_marker = b"hash: sha256:";
    let pos = bad_hash.windows(hash_marker.len()).position(|w| w == hash_marker).unwrap()
        + hash_marker.len();
    bad_hash[pos] = if bad_hash[pos] == b'0' { b'1' } else { b'0' };
    let error = contracta_core::v2::verify_signed_contract(
        &bad_hash, &manifest, pin, None
    ).unwrap_err();
    assert_eq!(error.code, "DIGEST_MISMATCH");

    let mut duplicate_trailer = source.clone();
    duplicate_trailer.extend_from_slice(b"hash: sha256:");
    duplicate_trailer.extend_from_slice(&vec![b'0'; 64]);
    duplicate_trailer.push(b'\n');
    let error = contracta_core::v2::verify_signed_contract(
        &duplicate_trailer, &manifest, pin, None
    ).unwrap_err();
    assert_eq!(error.code, "TRAILER_SHAPE");
}


#[test]
fn rust_v2_consumes_shared_signed_rejection_vectors_with_exact_categories() {
    let root = "../../fixtures/v2/golden";
    let source = fs::read_to_string(format!("{root}/minimal.contracta")).unwrap();
    let manifest = fs::read_to_string(format!("{root}/minimal.manifest.json")).unwrap();
    let vectors: Value = serde_json::from_slice(
        &fs::read(format!("{root}/signed-rejection-vectors.json")).unwrap()
    ).unwrap();
    assert_eq!(vectors["profile"], "contracta.v2.signed-rejection-vectors");
    let original_pin = "sha256:52ab59d88ec7c43c3215681a469e54c4f32494318eb2aee2b5b6c98d36f8cb93";

    for vector in vectors["vectors"].as_array().unwrap() {
        let id = vector["id"].as_str().unwrap();
        let target = vector["target"].as_str().unwrap();
        let operation = vector["operation"].as_str().unwrap();
        let mut candidate_source = source.clone();
        let mut candidate_manifest = manifest.clone();
        let mut candidate_pin = original_pin.to_string();
        let value = match target {
            "source" => &mut candidate_source,
            "manifest" => &mut candidate_manifest,
            "trust_pin" => &mut candidate_pin,
            other => panic!("unsupported signed fixture target: {other}"),
        };
        match operation {
            "replace" => {
                let from = vector["from"].as_str().unwrap();
                let to = vector["to"].as_str().unwrap();
                assert!(value.contains(from), "fixture source missing token for {id}");
                *value = value.replacen(from, to, 1);
            }
            "append" => value.push_str(vector["to"].as_str().unwrap()),
            other => panic!("unsupported signed fixture operation: {other}"),
        }
        let error = contracta_core::v2::verify_signed_contract(
            candidate_source.as_bytes(),
            candidate_manifest.as_bytes(),
            &candidate_pin,
            None,
        ).unwrap_err();
        assert_eq!(error.code, vector["expected_code"].as_str().unwrap(), "{id}");
    }
}


#[test]
fn rust_v2_consumes_shared_manifest_rejection_vectors_with_exact_categories() {
    let root = "../../fixtures/v2/golden";
    let source = fs::read(format!("{root}/minimal.contracta")).unwrap();
    let manifest = fs::read_to_string(format!("{root}/minimal.manifest.json")).unwrap();
    let vectors: Value = serde_json::from_slice(
        &fs::read(format!("{root}/manifest-rejection-vectors.json")).unwrap()
    ).unwrap();
    assert_eq!(vectors["profile"], "contracta.v2.manifest-rejection-vectors");
    assert_eq!(vectors["vectors"].as_array().unwrap().len(), 9);
    let pin = "sha256:52ab59d88ec7c43c3215681a469e54c4f32494318eb2aee2b5b6c98d36f8cb93";

    for vector in vectors["vectors"].as_array().unwrap() {
        let id = vector["id"].as_str().unwrap();
        let operation = vector["operation"].as_str().unwrap();
        let mut candidate = manifest.clone();
        match operation {
            "replace" => {
                let from = vector["from"].as_str().unwrap();
                let to = vector["to"].as_str().unwrap();
                assert!(candidate.contains(from), "fixture source missing token for {id}");
                candidate = candidate.replacen(from, to, 1);
            }
            "append" => candidate.push_str(vector["to"].as_str().unwrap()),
            other => panic!("unsupported manifest vector operation: {other}"),
        }
        let error = contracta_core::v2::verify_signed_contract(
            &source, candidate.as_bytes(), pin, None
        ).unwrap_err();
        assert_eq!(error.code, vector["expected_code"].as_str().unwrap(), "{id}");
    }
}


#[test]
fn rust_verified_contract_ast_is_detached_from_verifier_state() {
    let root = "../../fixtures/v2/golden";
    let source = fs::read(format!("{root}/minimal.contracta")).unwrap();
    let manifest = fs::read(format!("{root}/minimal.manifest.json")).unwrap();
    let vectors: Value = serde_json::from_slice(
        &fs::read(format!("{root}/golden-vectors.json")).unwrap()
    ).unwrap();
    let verified = contracta_core::v2::verify_signed_contract(
        &source, &manifest, vectors["trust_pin"].as_str().unwrap(), None
    ).unwrap();

    let mut detached = verified.ast().unwrap();
    detached["identity"]["contract_id"] = Value::String("mutated".to_string());
    assert_eq!(
        verified.ast().unwrap()["identity"]["contract_id"],
        "demo_contract",
        "mutating a returned AST must not mutate verifier-owned state"
    );
}


#[test]
fn rust_v2_consumes_shared_seeded_boundary_corpus_with_exact_categories() {
    let root = "../../fixtures/v2/golden";
    let vectors: Value = serde_json::from_slice(
        &fs::read(format!("{root}/seeded-boundary-vectors.json")).unwrap()
    ).unwrap();
    assert_eq!(vectors["profile"], "contracta.v2.seeded-boundary-vectors");
    assert_eq!(vectors["generator"], "xorshift32");
    assert_eq!(vectors["seed"], 1831565813u64);

    let mut state = 1831565813u32;
    let mut next_u32 = || {
        state ^= state.wrapping_shl(13);
        state ^= state >> 17;
        state ^= state.wrapping_shl(5);
        state
    };
    let generated_documents: Vec<u64> = (0..8)
        .map(|_| 65537 + (next_u32() % 256) as u64)
        .collect();
    let generated_signatures: Vec<u64> = (0..12)
        .map(|_| 120 + (next_u32() % 17) as u64)
        .collect();
    let fixture_documents: Vec<u64> = vectors["document_lengths"].as_array().unwrap()
        .iter().map(|v| v.as_u64().unwrap()).collect();
    let fixture_signatures: Vec<u64> = vectors["signature_hex_lengths"].as_array().unwrap()
        .iter().map(|v| v.as_u64().unwrap()).collect();
    assert_eq!(fixture_documents, generated_documents);
    assert_eq!(fixture_signatures, generated_signatures);
    let generated_bad_chars: Vec<String> = (0..8)
        .map(|_| {
            let alphabet = b"ghijklmnopqrstuvwxyz";
            (alphabet[(next_u32() % 20) as usize] as char).to_string()
        })
        .collect();
    let fixture_bad_chars: Vec<String> = vectors["manifest_digest_bad_chars"].as_array().unwrap()
        .iter().map(|v| v.as_str().unwrap().to_string()).collect();
    assert_eq!(fixture_bad_chars, generated_bad_chars);

    for length in vectors["document_lengths"].as_array().unwrap() {
        let size = length.as_u64().unwrap() as usize;
        let error = contracta_core::v2::parse_contract_body(&vec![b'x'; size])
            .expect_err("oversized document must be rejected");
        assert_eq!(error.code, "INPUT_LIMIT", "document length {size}");
    }

    let source = fs::read_to_string(format!("{root}/minimal.contracta")).unwrap();
    let manifest = fs::read(format!("{root}/minimal.manifest.json")).unwrap();
    let golden: Value = serde_json::from_slice(
        &fs::read(format!("{root}/golden-vectors.json")).unwrap()
    ).unwrap();
    let pin = golden["trust_pin"].as_str().unwrap();

    for (length, expected_code) in vectors["signature_hex_lengths"].as_array().unwrap()
        .iter().zip(vectors["signature_expected_codes"].as_array().unwrap()) {
        let size = length.as_u64().unwrap() as usize;
        let mut lines: Vec<String> = source.lines().map(str::to_owned).collect();
        let signature_line = lines.iter_mut()
            .find(|line| line.starts_with("sig: ed25519:"))
            .expect("signed fixture must have a signature trailer");
        *signature_line = format!("sig: ed25519:{}", "0".repeat(size));
        let mutated = format!("{}\n", lines.join("\n"));
        let error = contracta_core::v2::verify_signed_contract(
            mutated.as_bytes(), &manifest, pin, None
        ).expect_err("wrong signature encoding length must be rejected");
        assert_eq!(error.code, expected_code.as_str().unwrap(), "signature hex length {size}");
    }

    for bad_char in vectors["manifest_digest_bad_chars"].as_array().unwrap() {
        let bad_char = bad_char.as_str().unwrap();
        let mut candidate_manifest = manifest.clone();
        let marker = b"sha256:";
        let digest_start = candidate_manifest.windows(marker.len())
            .position(|window| window == marker).unwrap() + marker.len();
        candidate_manifest[digest_start] = bad_char.as_bytes()[0];
        let error = contracta_core::v2::verify_signed_contract(
            source.as_bytes(), &candidate_manifest, pin, None
        ).expect_err("malformed digest encoding must be rejected");
        assert_eq!(error.code, "STATIC_VALIDATION", "digest character {bad_char}");
    }
}
