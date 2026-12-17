# Contracta Language Design — v0.1

## Objective

Contracta is a declarative DSL for contraction claims about operators used in machine learning, numerical analysis, and iterative computation. A program declares spaces, metrics, domains, operators, assumptions, invariants, contraction obligations, evidence methods, and required assurance levels.

Declaring a bound does not make it true.

## First-class concepts

### Space and metric
A space identifies the state type. A metric defines how states are compared. The first executable profile should support finite-dimensional real vectors with Euclidean and weighted Euclidean metrics. Abstract metric spaces may be specified before they are executable.

### Domain
A domain is the subset on which a claim is made. It may be described by intervals, constraints, or a predicate. Global and domain-restricted claims are distinct.

### Operator
An operator maps states to states. Initial kinds are native (deterministic implementation), learned (model artifact and inference adapter), and composed (composition of declared operators). For learned operators, artifact, preprocessing, precision, and inference configuration are identity-bearing inputs.

### Contraction
For operator T on domain D with metric d, the claim is:

    d(T(x), T(y)) <= q * d(x, y)
    for all x,y in D, where 0 <= q < 1.

The universal quantifier is essential. Finite sampling cannot establish it.

### Invariant
An invariant obligation establishes T(D) is a subset of D. This is separate from the pairwise contraction inequality and is needed for a self-map fixed-point argument.

## Illustrative syntax

    contract "learned_update"

    space State:
        type = vector[128]
        metric = euclidean

    domain Admissible:
        predicate = "state_norm(x) <= 2.0"

    operator Update:
        kind = learned
        artifact = "models/update.onnx"
        input = State
        output = State

    claim Update_is_contractive:
        operator = Update
        domain = Admissible
        factor = 0.82
        property = contraction

    claim Update_preserves_domain:
        operator = Update
        domain = Admissible
        property = invariant

    verify Update_is_contractive:
        method = interval_bound
        assurance = certified

    verify Update_preserves_domain:
        method = interval_bound
        assurance = certified

    verdict:
        require = [Update_is_contractive, Update_preserves_domain]
        on_insufficient_evidence = abstain

This is a specification example, not evidence that the model has been certified.

## Evidence methods

- analytic: derivation or theorem with explicit assumptions;
- interval_bound: sound interval/enclosure computation;
- formal: proof checked by a trusted proof kernel;
- numerical_test: finite experiments, diagnostic only;
- empirical_lipschitz: observed estimate, not a certified global bound.

Methods have different assurance ceilings. Empirical evidence cannot be relabelled as certified.

## Non-goals for v0.1

- General-purpose ML training language.
- Replacement for Python, PyTorch, JAX, or ONNX Runtime.
- Automatic proof discovery for arbitrary neural networks.
- Treating observed convergence as proof of contraction.
- Rust runtime or mandatory Lean dependency.

The grammar and semantics must be versioned. Every result must identify language, parser, checker, and evidence-schema versions.
