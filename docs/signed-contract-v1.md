# Contracta Signed Contract v1 (SC-01)

**Status:** experimental reference profile  
**Implementation:** python/contracta_sc01.py  
**Scope:** parsing, canonical identity, signing, and signature verification only.

## 1. Purpose and trust model

SC-01 accepts a closed five-section text contract. It converts the text into a semantic AST, hashes the canonical AST, and authenticates that digest with Ed25519. Verification requires an independently trusted public-key fingerprint.

The profile assumes one accountable signer. It does not provide consensus, availability, censorship resistance, key revocation infrastructure, evidence measurement integrity, numeric evaluation, or execution-log chaining.

A signature establishes that the holder of the corresponding private key authorized the parsed contract. It does not establish that the contract is correct or wise.

## 2. Text grammar

The document contains these sections in exactly this order:

1. identity
2. evidence
3. rules
4. loop
5. guarantees

Each section has a fixed header and sequential clauses beginning at 1. The final ¶# clause is mandatory and carries the final semantic item in that section. The document ends with exactly § END CONTRACT.

The current grammar deliberately supports a narrow profile:
- version and formatter are both 1;
- semantics are exactly: bounds=as-written; equality=passes; evaluation=first-match;
- evidence bounds are integer intervals with explicit inclusive/exclusive delimiters;
- rules are integer comparisons, integer ratio comparisons, and one mandatory final else clause;
- ratio rules are restricted to current <= numerator/denominator * previous;
- continuation is only on ABSTAIN;
- the tracked digests are exactly contract, closure, and payload;
- changing the contract withdraws prior verdicts, and signatures are mandatory.

Identifiers and semantic tokens use restricted ASCII grammar. CRLF, carriage returns, BOM, tabs, blank lines, trailing whitespace, control characters, format characters, zero-width characters, malformed numbering, and unsupported clauses are rejected. Maximum input size is 64 KiB.

## 3. Numeric safety profile

- Evidence bounds and comparison thresholds are nonnegative integers no larger than 10^9.
- Ratio numerator and denominator are nonnegative integers, with 0 <= n < d <= 10^6 and d > 0.
- max_steps is between 1 and 10,000.
- Therefore the largest cross-product in the declared numeric profile is at most 10^15, below the signed 64-bit maximum.
- The parser does not evaluate evidence. The next milestone must apply exact integer cross-multiplication and validate evidence-domain membership before rules.

## 4. Canonical AST and digest

The parser constructs a semantic AST. Canonical JSON uses:
- UTF-8;
- NFC-normalized strings and object keys;
- lexicographically sorted object keys;
- no insignificant whitespace;
- arrays in declared order;
- JSON booleans and null in standard lowercase form;
- integer values only; floats and non-finite values are rejected;
- duplicate keys and NFC-normalization key collisions are rejected.

The contract digest is:

    D_C = SHA256(
        UTF8("contracta.v1.contract:") || CanonicalJSON(AST)
    )

The digest is encoded as sha256: followed by 64 lowercase hexadecimal characters.

## 5. Signature and signer pinning

The Ed25519 message is the UTF-8 encoding of these three lines:

    contracta.v1
    <signer>
    <contract-digest>

The signed document trailer has exactly four lines:

    hash: sha256:<64 lowercase hex>
    sig: ed25519:<128 lowercase hex>
    pub: ed25519:<64 lowercase hex>
    key: sha256:<64 lowercase hex>

The key line is the SHA-256 fingerprint of the embedded raw 32-byte public key. It is not an independent trust anchor. Verification MUST also receive expected_fingerprint from an out-of-band trusted channel and require exact equality before accepting the signature.

The private key must never be embedded in the contract or its digest. Production private keys should be held in a hardware token or an appropriately protected secret store. The repository's tests generate ephemeral keys and do not publish private key material. The committed bar-step-check sample is signed by a one-off test key whose private key is not retained. Its adjacent fingerprint file is a fixture pin for reproducibility tests, not an independent production trust channel.

## 6. API boundary

- parse_contract_body(body) parses and validates an unsigned body.
- contract_digest(ast) computes the domain-separated digest.
- sign_contract_body(body, private_key) produces the signed text.
- verify_signed_contract(text, expected_fingerprint) validates the grammar, digest, fingerprint, and Ed25519 signature.

There is deliberately no evaluation API in SC-01. A future evaluator must accept only a verified-contract handle at its public boundary; callers must not be able to obtain an authorized verdict by constructing an arbitrary AST.

## 7. Explicit non-claims

SC-01 does not yet:
- evaluate evidence or produce PASS/FAIL/ABSTAIN;
- generate or verify execution closure chains;
- authenticate a terminal log checkpoint;
- implement revocation or contract supersession records;
- generate Lean code or prove evaluator soundness;
- provide cross-language Rust/Python canonical-hash conformance.

These are subsequent experiment milestones, not implied properties of the signed contract parser.
