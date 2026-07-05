# Tier 1 Approach: Irssi Foundations for Later Application Demos

This document takes a forward-looking pass over the Irssi Tier 1 plan using the later Zcash `CandidateVulns.md` and `CandidateDesigns.md` catalogs as an architecture stress test.

Zcash remains Tier 2. Its consensus rules, activation heights, wallet semantics, C++ ownership patterns, and Rust FFI are not Irssi deliverables. The purpose of looking ahead is narrower: avoid encoding Irssi APIs and source shapes so specifically that the facts and rules cannot later express the same class of invariant in another application.

## Outcome

Keep the current Irssi priorities, but implement them through six reusable foundations:

1. stable identities and semantic roles;
2. operations, obligations, and state transitions;
3. validation-before-sink reasoning;
4. resource registration and lifetime protocols;
5. numeric expression, range, and extent relationships;
6. language-neutral provenance and report outcomes.

The Tier 1 acceptance target remains an Irssi vulnerable/baseline/fixed differential. A fact family is not justified merely because Zcash might need it later. Conversely, a Tier 1 implementation should not hard-code `signal_add`, `SCRAM_SUCCESS`, or `SSL_get_verify_result` into the extractor when a generic fact plus an API/project contract can express the meaning.

## Shared foundation map

| Foundation | Tier 1 Irssi consumers | Later Tier 2 consumers | Tier 1 boundary |
| --- | --- | --- | --- |
| Stable entity/value identity and roles | SCRAM verifier/value matching, TLS hostname value, callback context, source tag | signature/message/branch binding, batch identity, FFI object/index identity | Implement function-local and configured interprocedural identity; defer arbitrary alias analysis |
| Obligation and state facts | callback must be cancelled, STARTTLS must establish TLS or fail closed, registered handler must be removed | batch must be finalized, verifier typestate, cache entry valid only after validation | Implement small configured protocols; do not build a general model checker |
| Validation before sink | SCRAM comparison before success, TLS checks before acceptance, bounds checks before copy | proof validation before mempool/chain update, signature verification before acceptance | Add same-entity dominance and correct result polarity; defer Zcash-specific sink contracts |
| Resource lifecycle | GLib registration/removal, signal lifecycle symmetry, refcounted destruction | RAII obligations, observer teardown, C/FFI custom deleters | Model acquire/release/retain/use/destroy independent of C or C++ syntax |
| Numeric expression and extent | BIO terminator, password copy, OTR allocation/copy, bounded SASL assembly, pin comparison extent | amount accumulation, CompactSize, prevector allocation, FFI lengths | Preserve expression trees and widths; use the solver selectively |
| Policy/context | TLS verification policy, STARTTLS requirement, cryptographic RNG role | strict/disabled verifier context, activation-selected verifying key | Support corpus/project contracts; defer chain-height and consensus policy semantics |
| Structural interface facts | C function-pointer protocol tables, command registry, checked C downcasts | C++ Adapter/Decorator, Strategy, Builder, Visitor, special-member policy | Choose a C/C++-neutral vocabulary where possible; implement only Irssi-required C extraction now |
| Provenance and outcomes | target/corpus facts, vulnerable/fixed/design findings | C++/Rust/CXX evidence and Tier 2 reports | Keep source language and origin metadata extensible; no Rust extraction work in Tier 1 |

## Foundation 1: stable identities and semantic roles

Many weak rules prove only that a check exists somewhere. Both tiers need to prove that the check applies to the same value, object, registration, or batch that reaches a success or state-changing operation.

Tier 1 should establish stable IDs for:

- functions and source units;
- call sites and returned values;
- parameters, locals, fields, and simple derived values;
- callback registrations, returned source tags, callback functions, and callback contexts;
- allocated buffers and their extents;
- protocol objects and policy records.

Semantic roles should come from corpus or project contracts when available:

- `verification_result`, `expected_authenticator`, `received_authenticator`;
- `hostname`, `certificate`, `signature`, `message`, `nonce`, `random_source`;
- `callback`, `callback_context`, `source_tag`;
- `buffer`, `buffer_extent`, `copy_extent`, `accumulated_length`;
- `acceptance_sink`, `state_update_sink`, `destruction_sink`.

Irssi proof points:

- the received SCRAM verifier must be compared with the computed server signature;
- the callback context passed to `i_input_add` must be the object later freed;
- the tag returned by registration must be the tag passed to cancellation;
- hostname verification must apply to the certificate/connection accepted by the TLS path.

Forward-looking constraint: do not use variable names as authoritative identity. Name-based role candidates may remain a compatibility fallback, but contracts and dataflow should win.

## Foundation 2: operations, obligations, and state transitions

Represent protocols as facts about operations and obligations instead of one predicate per library.

Candidate generic operations:

```text
register(Resource, Callback, Context) -> Handle
cancel(Handle)
retain(Object)
release(Object)
destroy(Object)
validate(Validator, Subject) -> Result
compare(Expected, Received) -> Result
transition(Object, FromState, ToState)
accept(Subject)
update_state(Subject, Sink)
```

Candidate obligation facts:

```text
requires_before(destroy(Context), cancel(Handle))
requires_before(accept(Subject), successful_validation(Subject))
requires_pair(register(Registration), unregister(Registration))
requires_terminal(UpgradeAttempt, established_or_failed_closed)
```

Irssi can prove the first useful slices:

- GLib source registration creates a cancellation-before-destruction obligation;
- signal/command registration creates a lifecycle-pair obligation;
- STARTTLS request creates an obligation to establish TLS or disconnect;
- a queued or partially assembled SASL message creates completion, rejection, or timeout cleanup obligations.

These facts later accommodate RAII destructors and single-use Rust validators without changing the rule vocabulary. Tier 1 does not need to extract C++ destructors or Rust `Option::take()` yet.

## Foundation 3: validation before a typed sink

Generalize SCRAM and TLS reasoning as:

```text
same-subject validation
+ accepted result polarity
+ validation dominates typed sink
-> design strength

typed sink reachable without required validation
-> bug risk
```

Tier 1 sinks include:

- authentication success returns;
- continued IRC processing after STARTTLS;
- TLS connection acceptance;
- a copy, index, dereference, or free;
- callback-context destruction.

The sink type matters. A diagnostic log or alternate verification must not satisfy an acceptance obligation. This distinction is directly useful for Irssi's SCRAM mutation and later prevents a Tier 2 diagnostic verification over an old consensus hash from being mistaken for the acceptance-bearing check.

Minimum Tier 1 facts:

- `value_derived_from` for simple assignments, arguments, returns, and selected helper summaries;
- `call_dominates_call` and validation-result branch polarity;
- `return_outcome` or equivalent success/failure classification;
- configured operation roles for validators and sinks;
- same-value/same-object joins.

Defer arbitrary interprocedural path proof. Add project-local summaries only for concrete Tier 1 blockers, beginning with hostname verification.

## Foundation 4: resource and lifetime protocols

The callback slice should be implemented as a resource protocol rather than a GLib-only detector.

Core facts should describe:

- acquisition/registration API and returned handle;
- callback and retained context;
- cancellation/release API;
- object destruction and free operations;
- whether dispatch is active;
- ownership/refcount changes;
- lifecycle owner such as module or enclosing object.

This single foundation supports Tier 1 findings for:

- Observer/Event Bus structure;
- mutation-safe observer removal during dispatch;
- init/deinit registration symmetry;
- cancellation before callback-context destruction;
- callback-after-free;
- reference-counted deferred destruction.

Later it can support C++ scoped guards, custom-deleter `unique_ptr`, and FFI borrows. Do not encode RAII as the only safe form; Irssi demonstrates disciplined manual C lifecycles.

Contract configuration should define API families, for example:

```text
register_api(i_input_add, handle_return, callback_arg=3, context_arg=4)
cancel_api(g_source_remove, handle_arg=1)
destroy_api(g_free, object_arg=1)
```

The exact schema can differ, but API positions and effects belong in contracts rather than rule code.

## Foundation 5: numeric expressions, ranges, and extents

Preserve more than flattened literals. Bounds reasoning in both tiers needs:

- expression operators and operand identity;
- source and destination integer widths and signedness;
- allocation extent and element size;
- buffer extent, index, copy extent, and terminator writes;
- range guards and their branch polarity;
- cumulative versus per-element bounds;
- persistent/accumulated buffer length.

Tier 1 proof points:

- `BIO_read(..., sizeof(buffer))` followed by `buffer[length]` needs a strict upper bound;
- `memcpy(buffer, password, length + 1)` needs destination extent at least `length + 1`;
- OTR allocation arithmetic must cover the later copies using the original width;
- a pin comparison must cover the complete expected and computed values;
- SASL fragment accumulation must remain under a total bound, not just a per-fragment bound.

Forward-looking constraint: represent `length + 1`, `count * element_size`, narrowing, and post-addition guards explicitly. This is enough to later express Zcash amount totals and container capacities without adding Zcash-specific arithmetic facts.

Use SMT only after extraction supplies a focused candidate expression and path conditions. A solver result without source-level operand and sink provenance is not a demo finding.

## Foundation 6: language-neutral provenance and outcomes

Facts should retain:

- source language;
- source unit and span;
- target/corpus/overlay role;
- stable fact ID and term;
- entity/value IDs;
- confidence or derivation trust;
- optional contract source.

Do not make the common schema depend on C++ classes. Prefer concepts such as `type`, `record`, `interface`, `field`, `operation`, `implementation`, `delegates_to`, and `owns`. C extraction may emit a C record/function-pointer implementation; future C++ extraction may emit a virtual interface or RAII owner; Rust may emit a trait or typestate transition.

Reports should keep these outcomes distinct even when they share evidence:

- `bug-risk` — a required invariant is violated or an unsafe path exists;
- `design-strength` — a concrete positive invariant is proved;
- `structural-pattern` — a design shape exists, without claiming its implementation is safe;
- `coverage-gap` — the candidate is known but required facts or reasoning are absent.

For example, “Observer exists” and “observer removal is mutation-safe” are different findings. “Strategy selectable” does not imply that selecting a disabled security policy is safe.

## Imported considerations for specific Irssi candidates

### TLS hostname verification

Import: same-subject interprocedural summaries. The baseline helper must summarize hostname binding to the accepted certificate/host. A function-name allowlist is acceptable only as a temporary fixture contract, not as the final rule.

### SCRAM verification

Import: verifier/message roles, same-value dataflow, result polarity, and validation-before-success. This should become the small Tier 1 exemplar for later proof/signature dominance, but it should remain expressed as authentication-value verification rather than “Zcash-like proof validation.”

### Callback lifetime and Observer

Import: resource obligations and listener identity. Extract registration once and consume it for structural Observer, lifecycle symmetry, safe cancellation, mutation-safe dispatch, and use-after-free risk.

### STARTTLS

Import: explicit protocol state and typed sinks. Model `plaintext -> upgrade_requested -> tls_established` plus fail-closed termination. Do not implement a general temporal engine; a small function/interprocedural state summary is sufficient for the fixture.

### OTR and copy bounds

Import: exact expression identity, widths, allocation extent, and later copy/index extent. Avoid one rule per allocation formula.

### C protocol tables and checked downcasts

Import: neutral interface/implementation/delegation concepts. Irssi extraction should not require C++ `class_decl`; later C++ Adapter and Strategy rules should consume compatible relationship facts.

## Tier 1 implementation order

### P0: credibility remains first

1. Build the deterministic runner and normalized report.
2. Add vulnerable/baseline/fixed assertions for stable findings.
3. Fix hostname-helper summarization so the baseline is negative for the bug risk and positive for chain-plus-hostname verification.

### P1: callback resource protocol

1. Define generic registration/cancellation/context/handle facts and contract format.
2. Extract Irssi GLib and signal/command registrations.
3. Produce callback-after-free and cancellation-before-destruction outcomes from the same facts.
4. Add structural Observer and registration-symmetry outcomes separately.

### P1: validation-before-sink

1. Add stable value IDs, validation result polarity, and typed success sinks.
2. Prove SCRAM verification-before-success and the bypass mutation.
3. Reuse the same mechanism for hostname/TLS acceptance where helper summaries provide the missing edge.

### P2: expression and protocol state

1. Preserve arithmetic expression identity and widths for BIO/password/OTR cases.
2. Add accumulated-length reasoning for SASL.
3. Add the narrow STARTTLS state summary.
4. RNG-source-to-security-value provenance is complete for SCRAM client nonce generation: the workflow distinguishes predictable `rand()` from checked `RAND_bytes()`.

### P3: structural and project policy

1. Add C interface/implementation/delegation and checked-cast facts.
2. Keep layered dependency policy opt-in and configured.

## Explicit Tier 2 deferrals

Do not add these to the Tier 1 completion gate:

- Zcash consensus activation-height or verifying-key contracts;
- batch proof validation or validity-cache semantics;
- C++ Rule-of-Five/Rule-of-Zero ownership classification;
- C++ Builder and `std::variant` Visitor detection;
- Rust typestate or CXX borrow/lifetime extraction;
- wallet-specific secret-memory policy;
- whole-project monetary or consensus arithmetic;
- whole-tree architectural conformance.

Tier 1 should leave room for them through neutral facts and extensible provenance, not implement them speculatively.

## Acceptance and anti-overfitting rules

Every Tier 1 capability slice must satisfy all of the following:

1. one Irssi vulnerable or broken fixture/path;
2. one unchanged-baseline negative assertion;
3. one fixed or positive-design assertion where the invariant has a useful secure form;
4. supporting facts tied to original source;
5. no dependency on demo comments, branch names, filenames, or `_vuln` names;
6. API meaning supplied by a reusable corpus/project contract when feasible;
7. rule logic stated in terms of roles, identity, order, state, lifetime, or extent;
8. at least one small non-Irssi synthetic fixture with renamed functions/types to catch accidental name coupling.

The non-Irssi fixture is a generalization smoke test, not a Tier 2 implementation. It should be minimal and exercise the same invariant with different surface syntax.

## Defensible planning claim

Tier 1 is still an Irssi demo. The forward-looking claim is only that its foundational facts and rule shapes are selected against a second, harder application catalog. Until Zcash-specific fixtures run, do not claim that Tier 1 facts are sufficient for Zcash, C++ ownership, or Rust FFI analysis.
