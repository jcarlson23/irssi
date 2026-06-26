# Candidate Design Detections for the Irssi C Demo

This document identifies good design patterns in Irssi that are candidates for positive static-analysis findings. It is a companion to `CandidateVulns.md`: these are not claims that every occurrence is correct, but source-backed shapes whose useful invariants could be recognized and explained.

The review used the `vulnerable` branch at commit `c2d6dfb4`. That branch contains intentional security defects documented in `CandidateVulns.md`; none of those mutations are treated as design strengths here. For rules with a security consequence, the unchanged upstream baseline at `43f1727e` should provide the positive fixture.

## Starting point: what `cpp-class-logic` can reuse

Irssi is C, despite living under `examples/cpp`, so the current CRTP and Rule-of-Five rules do not apply. The current Adapter rule also requires two `class_decl` facts, an adapter field whose type is the adaptee class, and C++ member-method call paths. It will therefore miss Irssi's C records, function-pointer interfaces, free-function callbacks, and include-based record embedding.

The useful foundation is the fact model behind those rules: declared record types, fields, call paths, construction/destruction, and type relationships. Extending that model to C would make several Irssi designs recognizable without relying on names such as `init`, `destroy`, or `register`.

| Priority | Candidate | Representative source | Main analysis needed |
| --- | --- | --- | --- |
| P0 | C record inheritance with checked downcasts | `src/core/server-rec.h`, `src/irc/core/irc-servers.h` | Preprocessor-aware record layout and discriminator flow |
| P0 | Protocol factory plus strategy table | `src/core/chat-protocols.h`, `src/irc/core/irc-core.c` | Function-pointer assignment and indirect-call resolution |
| P0 | Mutation-safe Observer/Event Bus | `src/core/signals.c` | Callback registration, dispatch, and mutation modeling |
| P0 | Symmetric lifecycle registration | `src/otr/otr-module.c`, `src/otr/otr-fe.c` | Cross-function resource pairing |
| P0 | Callback cancellation before context destruction | `src/core/net-sendbuffer.c` | Async registration/cancellation/lifetime facts |
| P1 | Deferred destruction through reference counting | `src/core/servers.c`, `src/core/signals.c` | Reference-state and callback-scope reasoning |
| P1 | Command registry and dispatch | `src/core/commands.c` | Registry-to-dispatch call paths |
| P1 | Bounded incremental protocol assembly | `src/irc/core/sasl.c` | Size invariants across persistent buffers |
| P2 | Layered protocol/frontend architecture | `src/meson.build`, source include graph | Project-wide dependency graph and policy input |

## P0 candidates

### DESIGN-1: C record inheritance with discriminator-checked downcasts

Irssi deliberately implements C inheritance by including the same field fragment at offset zero in base and derived records. `server-rec.h:1-8` labels the fragment as being used for inheritance. `_SERVER_REC` includes it in `servers.h`, while `_IRC_SERVER_REC` includes the same base fragment and appends IRC-specific fields in `irc-servers.h:50-116`.

The downcast is not an unchecked C cast. `IRC_SERVER()` first applies `SERVER()` and then `PROTO_CHECK_CAST()` (`irc-servers.h:27-41`). Those macros use `offsetof` plus the object's `type` and `chat_type` discriminators; `module_check_cast()` and `chat_protocol_check_cast()` return `NULL` when the discriminator does not match (`core/modules.c:27-44`, `core/chat-protocols.c:27-33`). Callers commonly test the result before accessing derived fields.

This is analogous to a tagged class hierarchy and is the closest Irssi match to `cpp-class-logic`'s existing class-relationship work.

Detection objective:

- infer prefix embedding when multiple complete records include the same field fragment before adding fields;
- identify the discriminator field and the set/check functions that establish its valid values;
- recognize a positive finding only when a downcast is dominated by a discriminator check, or the checked-cast result is tested before dereference;
- report the base record, derived record, discriminator, checked-cast helper, and protected dereference as provenance.

Guardrail: common initial sequence alone is not enough. Do not label arbitrary struct-prefix casts as good design without a stable layout relation and a checked tag.

### DESIGN-2: registered protocol factory and strategy table

`CHAT_PROTOCOL_REC` is an explicit interface table. It contains factory functions for chat networks, server setup, channel setup, and connections, plus protocol operations for connecting and creating channels and queries (`core/chat-protocols.h:4-25`).

The IRC module builds a concrete implementation in `irc_core_init()`: it assigns IRC constructors and operations into the table, then registers it (`irc/core/irc-core.c:86-133`). Generic core code looks up the table from a connection and invokes `server_init_connect` and `server_connect` indirectly (`core/servers.c:367-376`). Server instances also carry per-protocol strategies such as `channels_join`, `ischannel`, `send_message`, and `split_message` (`core/server-rec.h:48-74`).

This is more precise than calling the code only Factory or Strategy: the registry selects a protocol implementation, its factory callbacks create protocol-specific records, and later operations dispatch through function pointers.

Detection objective:

- identify a record whose function-pointer fields form an interface;
- connect assignments of concrete functions to registration of that record;
- resolve consumers that retrieve a registered instance and call through its fields;
- distinguish factory slots by returned allocated subtype and strategy slots by behavior invoked on an existing object;
- accept C and C++ implementations, rather than requiring `class_decl` or virtual methods.

Guardrail: a record with one callback is not a Strategy. Require multiple related operations, at least one concrete population site, and an indirect-call consumer. A Factory finding should connect creation to a returned/stored object, not infer it from a `create_*` name.

### DESIGN-3: mutation-safe Observer/Event Bus

Irssi's signal subsystem is a concrete Observer implementation used to decouple modules. `signal_add_full_id()` stores callbacks in priority order (`core/signals.c:92-131`), while `signal_emit_real()` invokes all current hooks and supports stopping or continuing propagation (`core/signals.c:208-267`).

The implementation also handles the difficult case where an observer removes itself or another observer during notification. Removal during emission nulls the callback and increments `remove_count` instead of freeing the list node (`core/signals.c:145-160`). Dispatch skips null callbacks, and the nodes are reclaimed after the outermost emission completes (`core/signals.c:187-205`, `233-263`). A temporary signal reference similarly prevents the subject from being freed during dispatch (`core/signals.c:224-227`).

Detection objective:

- identify registration, removal, and fan-out dispatch over stored callbacks;
- recognize ordered observers when registration inserts by priority;
- prove mutation-safe dispatch when removal during iteration is deferred or iteration uses an equivalent stable snapshot;
- recognize balanced module cleanup through `signals_remove_module()` as an additional strength;
- emit separate findings for Observer structure and mutation-safe implementation so a weak observer implementation is not praised wholesale.

Guardrail: callback storage plus one invocation is not Observer. Require a multi-subscriber collection and a dispatch loop. Mutation safety requires evidence, not merely a `remove` API.

### DESIGN-4: symmetric lifecycle registration and teardown

Irssi modules consistently pair externally retained registrations in initialization with matching removal in deinitialization. For example, `otr_core_init()` adds three signal handlers and binds two commands; `otr_core_deinit()` removes those same handlers and unbinds the commands (`otr/otr-module.c:219-252`). `otr_fe_init()` and `otr_fe_deinit()` similarly pair thirteen command bindings (`otr/otr-fe.c:303-341`). Many smaller modules use the same form.

The useful design property is not the `_init`/`_deinit` spelling. It is set equality between acquired registrations and released registrations, including the registration key, callback identity, and user-data identity where applicable.

Detection objective:

- model APIs such as `signal_add*`/`signal_remove*`, `command_bind*`/`command_unbind*`, timer/input registration/cancellation, and protocol register/unregister as acquire/release pairs;
- associate lifecycle functions through call sites, module ownership, or configuration rather than names alone;
- compare normalized resource identities across the pair;
- produce positive findings only for complete pairs, and separately report missing or mismatched teardown;
- permit priority variants (`add_first`, `add_last`) to pair with the common removal API.

Guardrail: local allocation/free pairing is ordinary cleanup, not necessarily a module-lifecycle design. This rule should target resources retained by another subsystem beyond the registering call.

### DESIGN-5: cancel asynchronous work before destroying callback context

`net_sendbuffer_send()` registers `sig_sendbuffer` with the send-buffer record as callback context (`core/net-sendbuffer.c:113-138`). In the upstream baseline, `net_sendbuffer_destroy()` removes an active `send_tag` before freeing that record. The current `vulnerable` branch deliberately removes that cancellation; the exact contrast is documented as LIFE-1 in `CandidateVulns.md`. Independent safe shapes remain visible when a completed OTR worker cancels its input source before freeing its callback context (`otr/key.c:151-162`) and when status-bar teardown cancels its timer (`fe-text/statusbar-items.c:508-543`).

Detection objective:

- treat event-loop registration as an asynchronous retained reference from source tag to callback and context;
- connect the returned tag stored in an object to its cancellation API;
- prove cancellation dominates destruction of the context on teardown paths;
- optionally recognize tag invalidation after cancellation as a stronger form;
- provide a positive result for safe baseline fixtures and a lifetime-risk result for the planted LIFE-1 variant.

Guardrail: cancellation is required only while a source may still fire. Account for one-shot callbacks, cancellation performed by a callee, and APIs whose destruction implicitly cancels a source.

## P1 candidates

### DESIGN-6: reference-counted deferred destruction across callbacks

Server records have an explicit `refcount` (`core/server-rec.h:6`). `server_disconnect()` first marks the server disconnected and emits the disconnection signal, then drops its reference; its comment explains that the network handle cannot be destroyed while signal processing may still use it (`core/servers.c:500-525`). `server_unref()` performs final channel, signal, handle, and record cleanup only when the count reaches zero (`core/servers.c:528-570` and following).

The signal subsystem applies the same invariant internally: it references a signal before invoking hooks, defers destructive removal while emitting, then unreferences after dispatch (`core/signals.c:208-267`).

Detection objective:

- identify increment/decrement operations guarding a zero-count destructor path;
- prove that a potentially re-entrant or callback-mediated use is bracketed by a retained reference;
- recognize a two-phase state such as `disconnected` followed by final destruction;
- report underflow checks, nonzero early returns, and removal from global owner collections as supporting evidence.

Guardrail: an integer named `refcount` is insufficient. Require increment, decrement, a zero transition, and a destruction path. This is disciplined manual lifetime management, not RAII.

### DESIGN-7: extensible command registry and dispatch

`command_bind_full()` creates or extends a command record, stores module-owned callback metadata, and exposes execution through the signal subsystem (`core/commands.c:142-175`). `command_unbind_full()` removes the matching callback and destroys empty module/command records (`core/commands.c:229-252`). Dispatch expands command names and emits the selected `command <name>` signal, with subcommand and default-command fallback (`core/commands.c:267-334`).

This is a registry-backed variant of the Command pattern: behaviors are first-class callbacks selected from textual command input, and modules can add and remove them without modifying the dispatcher.

Detection objective:

- connect a command key and callback at registration to a key lookup and indirect dispatch;
- recognize module ownership and unregister symmetry;
- recognize fallback or chained handlers without requiring a one-command/one-object C++ shape;
- explain the extension point: new keys and callbacks do not add branches to the central dispatcher.

Guardrail: do not label a large `if`/`switch` parser as Command. Require stored behavior and indirect dispatch.

### DESIGN-8: bounded incremental protocol assembly

SASL payloads arrive as 400-byte fragments and persist across callbacks in `server->sasl_buffer`. `sasl_reassemble_incoming()` appends a fragment, rejects the accumulated request above `AUTHENTICATE_MAX_SIZE`, retains only a full-size continuation chunk, and otherwise decodes the completed request (`irc/core/sasl.c:147-218`). `sasl_step()` sends invalid payloads to a failure path and arms a response timeout after a valid partial or complete step (`irc/core/sasl.c:347-370`).

The design strength is a bounded accumulator with explicit incomplete, complete, and failed outcomes. This prevents an asynchronous parser from growing persistent state without limit.

Detection objective:

- identify a buffer stored in long-lived state and appended across callback invocations;
- prove a maximum accumulated length dominates retention and decoding/use;
- identify the three outcomes: retain partial state, consume completed state, reject and free oversized state;
- include timeout/cancellation of stalled protocol state as an optional stronger finding.

Guardrail: a bounds check on an individual fragment is not enough. The rule must connect the bound to the accumulated length after append and before the buffer escapes to persistent state or a decoder.

## P2 architectural candidate

### DESIGN-9: dependency direction across replaceable protocol and frontend layers

`docs/design.txt` states the intended hierarchy: protocol modules and frontends are separate, with common UI and GUI code unaware of specific chat protocols. The source supports this through the protocol interface table, signal boundary, `fe-common`, `fe-text`, and `fe-none` modules.

This is valuable but less suitable for inference from a single translation unit. A credible finding needs a project-wide include/call graph plus a declared layer policy. Without that policy, the analyzer can measure dependencies but cannot know that `core -> irc` is forbidden while `irc -> core` is expected.

Detection objective:

- allow configuration of layers and permitted dependency direction;
- derive direct include, symbol-call, type-reference, and link-target edges;
- recognize inversion when core code calls protocol behavior only through a registered interface or event boundary;
- report both conformance and concrete boundary violations.

Guardrail: directory names are hints, not proof. Make architectural policy explicit and keep this rule out of default single-file analysis.

## Recommended implementation sequence

1. Add C `struct` declarations, function-pointer fields, record-prefix/include relationships, free functions, and indirect-call facts to the shared fact model.
2. Implement DESIGN-2 first as the C generalization of class/interface reasoning. Its facts also support DESIGN-1 and DESIGN-7.
3. Add callback registration facts and resource-pair configuration; use them for DESIGN-3, DESIGN-4, and DESIGN-5.
4. Add stateful lifetime and size reasoning for DESIGN-6 and DESIGN-8 only after the structural rules have precise provenance.
5. Keep DESIGN-9 as an opt-in project rule with an explicit dependency policy.

Each detector should have paired fixtures: the Irssi positive form and a minimally changed negative form that breaks the defining invariant. Positive findings should state the proven invariant, not merely attach a design-pattern name.
