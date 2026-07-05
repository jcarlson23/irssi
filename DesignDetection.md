# Irssi Design Detection

This document tracks how the Irssi positive-design candidates are currently
detected. `CandidateDesigns.md` describes the source-backed design targets.
This file describes the implemented recognition rules, the explanation each
finding gives, and the places where the detector is still too narrow or needs
more general facts.

The current concert run scans these Irssi sources:

- `src/core/network-openssl.c`
- `src/core/net-sendbuffer.c`
- `src/core/signals.c`
- `src/core/commands.c`
- `src/irc/core/irc-core.c`
- `src/irc/core/sasl.c`

## Current Status

| Candidate | Current workflow | Report predicate | Status |
| --- | --- | --- | --- |
| DESIGN-1: checked C record inheritance | `analysis-workflows/c-record-inheritance.json` | `checked_c_record_downcast(...)` | Implemented for checked-cast macro assignment and guard-macro use; record-prefix layout is still corpus-backed |
| DESIGN-2: protocol factory plus strategy table | `analysis-workflows/c-interface.json` | `registered_c_interface_table(...)`, `c_interface_indirect_consumer(...)` | Implemented for table population, registration, and registry-resolved consumer dispatch; macro-mediated consumers are still partial |
| DESIGN-3: mutation-safe Observer/Event Bus | `analysis-workflows/callback-lifecycle.json` | `ordered_observer_priority_insertion(...)`, `observer_deferred_removal_during_dispatch(...)` | Implemented as separate ordered-insertion and mutation-safe dispatch findings |
| DESIGN-4: symmetric lifecycle registration | `analysis-workflows/callback-lifecycle.json` | `module_lifecycle_registration_symmetric(...)`, `module_lifecycle_registration_missing_teardown(...)`, `module_lifecycle_registration_mismatched_teardown(...)` | Implemented for positive symmetry plus missing/mismatched teardown risks |
| DESIGN-5: cancel async work before context destruction | `analysis-workflows/callback-lifecycle.json` | `callback_cancelled_before_context_destruction(...)` | Implemented for the safe baseline and contrasted with the planted risk |
| DESIGN-6: reference-counted deferred destruction | `analysis-workflows/callback-lifecycle.json` | `refcounted_deferred_destruction(...)` | Implemented for signal dispatch lifetime; broader server-object lifecycle expansion remains future work |
| DESIGN-7: command registry and dispatch | `analysis-workflows/c-command.json` | `registered_command_registry(...)` | Implemented |
| DESIGN-8: bounded incremental protocol assembly | `analysis-workflows/c-protocol-state.json` | `bounded_incremental_protocol_assembly(...)` | Implemented |
| DESIGN-9: layered protocol/frontend architecture | None | none | Deferred opt-in project-policy rule |

The concert worker includes the implemented design workflows and the summary
reader separates current positive design features from current vulnerabilities.
Current vulnerabilities are red, current positive design features are green,
and both groups remain priority sorted.

## Implemented Detectors

### DESIGN-1: Checked C Record Inheritance

Rule pack: `logic-packs/c-record-inheritance`.

Primary finding:

```text
checked_c_record_downcast(sig_sasl_over,'SERVER_REC','IRC_SERVER_REC','IS_IRC_SERVER',server,server,chat_type)
```

The detector combines project contracts for C prefix-record inheritance with
target evidence that a checked cast or guard macro protects derived-record use.
For Irssi, the corpus states that `IRC_SERVER_REC` has the `SERVER_REC` prefix
fragment, that `IRC_SERVER` checks the `chat_type` discriminator through
`chat_protocol_check_cast`, and that `IS_IRC_SERVER` is the corresponding guard
macro.

The concert finding explains that `sig_sasl_over()` checks `IS_IRC_SERVER(server)`
before using IRC-specific server fields. A separate regression also covers the
direct assignment shape `ircserver = IRC_SERVER(server)`, followed by a non-null
guard and derived-field use in `src/irc/core/irc-servers.c`.

Generalization notes:

- Good: the detector requires a prefix-record relation, a discriminator-backed
  checked-cast contract, a target guard or checked-cast assignment, and later
  derived-field use.
- Too narrow: Irssi's prefix layout and macro semantics are currently supplied
  by project contracts rather than inferred from `#include` fragments and macro
  expansion.
- Partial: the rule reports safe checked use; it does not yet report unchecked
  or wrong-discriminator downcast risks.
- Next generalization step: extract common-prefix record layout from headers,
  preserve `offsetof`/macro expansion evidence, and connect checked-cast result
  tests to arbitrary derived-field dereferences.

### DESIGN-2: Protocol Factory And Strategy Table

Rule pack: `logic-packs/c-interface`.

Primary finding:

```text
registered_c_interface_table(irc_core_init,'CHAT_PROTOCOL_REC',rec,chat_protocol_register,7,2)
```

Consumer finding shape:

```text
c_interface_indirect_consumer(create_server_setup,'CHAT_PROTOCOL_REC',rec,chat_protocol_find_net,create_server_setup,factory)
```

The detector looks for a record variable populated with multiple function
pointer assignments and then passed to a configured registration API. Corpus
contracts identify `g_new0` as C record allocation, `chat_protocol_register` as
an interface registration API, and `CHAT_PROTOCOL_REC` fields as factory or
strategy slots.

The finding explains that `irc_core_init()` builds a concrete implementation of
the `CHAT_PROTOCOL_REC` interface and registers it with the core protocol
registry. The factory and strategy counts are included so the report does not
collapse the pattern into a single callback assignment.

The consumer detector looks for a local variable whose value comes from a
configured interface lookup API, checks that the variable has an interface-table
type, then resolves later `var->slot(...)` calls against the configured slot
roles. For `src/fe-common/core/fe-server.c`, `create_server_setup()` assigns
`rec = chat_protocol_find_net(optlist)` and later dispatches through
`rec->create_server_setup()`, which resolves to the `create_server_setup`
factory slot on `CHAT_PROTOCOL_REC`.

Generalization notes:

- Good: the rule is driven by semantic contracts, function-pointer field
  assignments, lookup APIs, and `var->field` calls, not only by Irssi names.
- Too narrow: the Irssi source tag, lookup APIs, and field-role contracts are
  hand-authored.
- Partial: direct local consumers are resolved, but macro-mediated consumers
  such as `CHAT_PROTOCOL(server)->channel_create(...)` still need expansion.
- Next generalization step: infer interface roles from record layout and
  call/return behavior, then connect producer registrations and consumer
  lookups across broader multi-file target bundles.

### DESIGN-3a: Ordered Observer Insertion

Rule pack: `logic-packs/callback-lifecycle`.

Primary finding:

```text
ordered_observer_priority_insertion(signal_add_full_id,hook,priority,priority)
```

The detector looks inside the observer registration implementation for a
priority value assigned to a new hook, a loop-wrapped comparison against an
existing hook's priority, and pointer rewiring that links the new hook before
the compared list entry. For Irssi, `signal_add_full_id()` stores
`hook->priority = priority`, compares `priority <= (*tmp)->priority`, then
links `hook->next = *tmp` before assigning `*tmp = hook`.

The finding explains ordering as its own Observer property. It does not imply
that removal during dispatch is safe; that is reported separately.

Generalization notes:

- Good: the rule requires the defining ordered-list invariant, not just a
  parameter named `priority`.
- Too narrow: it currently recognizes direct `var->priority` and `var->next`
  pointer-list insertion shapes.
- Partial: binary heaps, sorted arrays, and helper-function insertion routines
  are not covered yet.
- Next generalization step: carry list-node identity through helper calls and
  support ordered containers beyond hand-linked lists.

### DESIGN-3b: Mutation-Safe Observer Dispatch

Rule pack: `logic-packs/callback-lifecycle`.

Primary finding:

```text
observer_deferred_removal_during_dispatch(signal_remove_func,signal_emit_real,signal_hooks_clean)
```

The detector looks for a removal API that does not immediately free a callback
node during active dispatch, a dispatch loop that skips removed callbacks, and a
cleanup path that reclaims deferred removals after the dispatch boundary.

The finding explains that `signal_remove_func()` defers destructive removal
while `signal_emit_real()` is walking the hook list, and that
`signal_hooks_clean()` performs the later reclamation. This is reported as the
mutation-safety part of Observer, not as a blanket claim that every signal use
is safe.

Generalization notes:

- Good: the rule recognizes deferred removal as a structural dispatch invariant.
- Too narrow: the current Irssi proof is helped by project contracts for
  `remove_count`, active emission, and signal cleanup behavior.
- Partial: this mutation-safety rule is intentionally separate from ordered
  insertion; a complete Observer report may include both findings.
- Next generalization step: support stable-snapshot iteration and copy-on-write
  observer lists as equivalent mutation-safe shapes.

### DESIGN-4: Symmetric Lifecycle Registration

Rule pack: `logic-packs/callback-lifecycle`.

Primary finding shape:

```text
module_lifecycle_registration_symmetric(RegisterApi,RemoveApi,RegisterIdApi,RemoveIdApi,CallbackSlot,ContextSlot)
```

One Irssi finding is:

```text
module_lifecycle_registration_symmetric(signal_add_full,signal_remove_full,signal_add_full_id,signal_remove_id,func,user_data)
```

The detector models registration APIs and removal APIs as retained-resource
families. It compares normalized registration identity across lifecycle pairs,
including callback, context, and optional lifecycle-key roles when those roles
are known.

The finding explains that a module can register callbacks with the signal
subsystem and later remove the same retained resource through the matching
removal family. The concert also aggregates this shape for the SASL callback
lifecycle when `src/irc/core/sasl.c` participates in the run.

The negative refinements report lifecycle-shaped registrations that have no
matching removal, or whose teardown removes the wrong callback/context identity
for the same lifecycle key. The key is optional and contract-driven: when a
project labels an event id, protocol id, or resource id argument as
`callback_lifecycle_key`, unrelated registrations with the same callback and
context no longer mask each other.

Generalization notes:

- Good: the rule is based on acquire/release API contracts rather than only
  `_init` and `_deinit` names, and lifecycle keys can be configured per API.
- Too narrow: current lifecycle association is still mostly local to configured
  families and observed registration/removal shapes. Negative findings are
  currently limited to lifecycle-shaped function names such as `start`, `init`,
  `stop`, `deinit`, `destroy`, and `teardown` to avoid helper-level noise.
- Partial: the negative rules prove missing or mismatched callback teardown, but
  do not yet infer ownership across arbitrary module frameworks.
- Next generalization step: compare resource identity across module lifecycle
  functions using ownership facts, call graph context, and normalized key data.

### DESIGN-5: Cancellation Before Callback Context Destruction

Rule pack: `logic-packs/callback-lifecycle`.

Primary positive finding:

```text
callback_cancelled_before_context_destruction(...)
```

The detector treats event-loop registration as a retained reference from a
source tag to a callback and callback context. It connects the returned tag to a
cancellation API and requires cancellation to occur before destruction of the
context object.

The finding explains the safe baseline shape for `net_sendbuffer_destroy()`:
the active `send_tag` is removed before `rec` is freed. The same facts also
produce the planted callback-after-free risk when the current vulnerable branch
destroys `rec` while the source tag remains registered.

Generalization notes:

- Good: one fact family produces both the bug risk and the positive safe
  teardown outcome.
- Too narrow: API contracts currently cover the GLib-shaped source-tag
  lifecycle needed by Irssi.
- Next generalization step: model one-shot callbacks, implicit cancellation by
  owner destruction, and callee-performed cancellation without requiring local
  spelling of the cancel call.

### DESIGN-6: Reference-Counted Deferred Destruction

Rule pack: `logic-packs/callback-lifecycle`.

Primary finding:

```text
refcounted_deferred_destruction(signal_emit_real,signal_ref,signal_unref,signal_unref_full,rec,refcount)
```

The detector looks for a dispatch or re-entrant use region bracketed by a
retain/release pair on the same object, plus a finalizer that defers destruction
while the object's count remains nonzero. For Irssi, `signal_emit_real()` calls
`signal_ref(rec)` before invoking `hook->func(...)` and later calls
`signal_unref(rec)`. The finalizer `signal_unref_full()` decrements
`rec->refcount`, returns early on the nonzero path, and reaches final cleanup
only when the count transitions to zero.

The finding explains that signal dispatch protects the signal record from
being destroyed while callbacks may still re-enter or mutate the signal system.
This is a lifetime-strength finding for the signal subsystem, not a claim that
all Irssi reference-counted objects are fully modeled.

Generalization notes:

- Good: the rule requires retain and release around a callback-like use, a
  nonzero early return, and concrete final destruction after the zero
  transition.
- Too narrow: retain, release, finalizer, and final-destroy roles are currently
  supplied by project contracts, and the callback call is recognized through a
  function-pointer-shaped callee.
- Partial: the implemented concert proof covers `signal_ref()` /
  `signal_unref()` dispatch lifetime. Server-side lifetimes such as
  `server_ref()` / `server_unref()` remain a broader expansion target because
  they mix refcounting with state transitions and signal emission.
- Next generalization step: infer retain/release/finalizer relationships from
  counter mutation and cleanup behavior, then support mark-state, signal, and
  unref lifecycle shapes without requiring hand-labeled APIs.

### DESIGN-7: Command Registry And Dispatch

Rule pack: `logic-packs/c-command`.

Primary finding:

```text
registered_command_registry(command_bind_full,command_unbind_full,parse_command,'rec->cmd','cb->func')
```

The detector requires stored command keys, stored callback metadata,
registration, unregister, and an indirect dispatch path. It rejects a pure
parser shape unless behavior is retained and later dispatched indirectly.

The finding explains that `command_bind_full()` registers command behavior,
`command_unbind_full()` removes matching behavior, and `parse_command()` routes
textual command input to the stored callback function.

Generalization notes:

- Good: the rule looks for registry-backed behavior selection, not a C++ Command
  class or a large branch table.
- Too narrow: key and callback slots are currently supplied by project facts
  such as `rec->cmd` and `cb->func`.
- Next generalization step: infer key/callback roles from field assignments,
  lookup predicates, and the eventual indirect call.

### DESIGN-8: Bounded Incremental Protocol Assembly

Rule pack: `logic-packs/c-protocol-state`.

Primary finding:

```text
bounded_incremental_protocol_assembly(sasl_reassemble_incoming,'server->sasl_buffer',enc_req,'AUTHENTICATE_MAX_SIZE','AUTHENTICATE_CHUNK_SIZE',g_base64_decode_step)
```

The detector looks for persistent protocol state, append or creation of a larger
accumulator, a maximum accumulated-length guard, an oversized reject/free path,
a partial-retention path, and a complete decode/free path.

The finding explains that `sasl_reassemble_incoming()` keeps fragmented SASL
payloads in `server->sasl_buffer`, rejects accumulated input above
`AUTHENTICATE_MAX_SIZE`, retains only incomplete chunks, and decodes complete
payloads through `g_base64_decode_step`.

Generalization notes:

- Good: the rule distinguishes accumulated length from per-fragment length.
- Too narrow: the Irssi proof uses project facts for the state slot, chunk
  bound, max bound, and decode API.
- Partial: timeout and cancellation of stalled protocol state are not yet part
  of the positive finding.
- Next generalization step: infer persistent accumulator identity and bounds
  from assignments and length expressions, then reuse the same facts for BIO,
  password, and OTR extent checks.

## Pending Detectors

### DESIGN-9: Layered Protocol/Frontend Architecture

Needed facts:

- project-wide include, call, type-reference, and link-target graph;
- explicit layer policy describing allowed and forbidden directions;
- recognition of event or interface boundaries as permitted inversion points.

Main risk of overspecialization: inferring policy from directory names. This
should remain opt-in and configured, because dependency direction is a project
architecture decision.

## Generalization Checklist

For each new design detector:

- prefer API/project contracts for semantic roles over function-name matching;
- keep bug-risk and design-strength outcomes separate even when they share facts;
- require the defining invariant, not just the pattern's vocabulary;
- add a renamed non-Irssi fixture to catch accidental name coupling;
- carry supporting facts into reports so the explanation names the proved
  invariant and the source evidence behind it.
