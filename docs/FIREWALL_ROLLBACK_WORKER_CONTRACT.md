# Firewall rollback worker contract

**Status: check-only worker boundary implemented. No mutating rollback worker,
nftables restore command, or firewall apply permission is enabled.**

This document closes the design gap between the read-only watchdog checker and
a future rollback worker. It is a prerequisite for implementation, not
authorization to enable firewall transactions.

## 1. Non-negotiable scope

The worker may inspect or change only:

- family: `inet`
- table: `router_control_zones`
- exact supported ownership marker:
  `router-control;owner=router-control;schema=1`

It must never use `flush ruleset`, flush an entire family, alter another
table, change an unrelated base chain, or infer ownership from a table name.
It must not invoke a shell. nftables input must be generated from validated,
bounded data and passed to a fixed executable using an argument array and a
fixed timeout.

Any ambiguity, unsupported nftables object, ownership mismatch, malformed
journal/snapshot, or failed verification means `FAILED_LOCKED`; preserve all
evidence and require an administrator.

## 2. Missing proof: expected applied-state fingerprint

The existing snapshot records the state before a transaction. It does not
prove what the worker is about to replace. A snapshot hash alone is therefore
not sufficient authorization to restore.

The journal now supports a transaction-bound fingerprint evidence field.
The `PREPARED` journal stores it as null. A transition to `ARMED` must attach
and durably read back the evidence in the same atomic journal replacement.
The evidence contains the exact state identity and binding fields below.
This is storage and validation groundwork only; no apply caller or worker is
enabled.

- transaction ID and snapshot ID;
- exact target table identity and ownership marker;
- canonical SHA-256 fingerprint of the complete target-table object set
  immediately after apply and before management confirmation;
- the supported nftables JSON/schema compatibility version;
- the boot ID and the deadline model used by the watchdog.

The journal validator rejects active/rollback states without evidence and
rejects evidence whose transaction, snapshot, boot ID or schema binding does
not match. The transition API accepts fingerprint data only for
`PREPARED` → `ARMED`. The current implementation does not itself execute or
authorize nftables apply; it also cannot prove that a supplied fingerprint
was captured from a live post-apply ruleset. That proof remains a required
worker/integration gate.

A read-only capture helper now obtains a fresh complete ruleset using the
fixed argument vector `nft -j list ruleset` (no shell), applies a timeout and
4 MiB output limit, rejects malformed or duplicate-key JSON, and fingerprints
only the exactly owned target table. The helper does not persist evidence or
arm the journal. The journal transition still accepts a fingerprint structure
from its internal caller, so live-source provenance is not yet enforced at
the storage boundary; a future transaction coordinator must call the capture
helper itself and pass its result directly while holding the transaction's
serialization lock. No caller may accept fingerprint fields from a UI or
untrusted request.

The transaction layer now exposes `verify_prepared_transaction_live_state()`.
It reloads the PREPARED journal and its exact snapshot from secured storage,
checks transaction/boot/snapshot bindings, captures the live owned table
internally, and compares its digest with the saved snapshot. It is a
read-only pre-apply stale-state gate: it does not persist fingerprint
evidence, change journal state, arm the watchdog, or authorize application.
It rejects absent prior owned-table state because no owned-table digest can
be compared. This helper is not a post-apply proof and does not close the
future apply/capture race. Any future apply coordinator must hold one
transaction-wide serialization lock across final preflight, apply, fresh
post-apply capture, evidence persistence and watchdog arming; the current
journal lock alone does not yet provide that full transaction boundary. It must be
bound to the same transaction and snapshot. It must not be a value supplied
by the web UI or copied from an untrusted request.

If the process crashes after applying rules but before the fingerprint is
durably stored, the worker must not guess. It must enter `FAILED_LOCKED`.
This narrow failure mode is preferable to overwriting an administrator's
subsequent firewall changes.

## 3. Preconditions before any restore

Under one exclusive kernel lock shared with every journal transition and
worker invocation:

1. Open the root-owned state directory and journal/snapshot files without
   following symlinks. Verify owner, type, mode, size, schema, checksums and
   exact file names.
2. Validate the complete journal. Match transaction ID, snapshot ID, boot ID,
   schema and deadline evidence. `PREPARED` is never rollback authorization.
3. Accept only `ROLLBACK_REQUIRED` (or a safely resumable
   `ROLLING_BACK` operation with durable progress evidence).
4. Read a fresh `nft -j list ruleset` using a fixed command and timeout.
5. Inspect the target table. Require the exact supported ownership marker.
   A missing, foreign, unknown or duplicate table is not safe to restore.
6. Canonicalize the complete target-table object set and compare it with the
   immutable post-apply fingerprint. Any difference means another actor may
   have changed it: transition to `FAILED_LOCKED` without mutation.
7. Validate the prior snapshot again, including its transaction ID and
   permitted object scope. Reject unsupported object types or expressions.
8. Build the complete bounded restore batch in memory and validate it with
   nftables check mode before any mutation.

No precondition may be skipped because a previous run reached
`ROLLING_BACK`.

## 4. Restore semantics

The first worker must support only two explicit prior states:

- `absent`: the snapshot contains no target-table objects. The worker may
  remove the current target table only after proving the exact marker and
  matching the post-apply fingerprint.
- `owned`: the snapshot contains exactly one target table with the exact
  marker and only objects belonging to that table. The worker may replace
  only that exact table with the validated snapshot contents, never the
  entire ruleset.

The implementation must use one atomic nftables batch for the narrowly
scoped table operation. It must not issue a sequence that first deletes the
table and later attempts to recreate it as separate independent operations.
If the installed nftables version cannot perform the required operation
atomically, rollback is unsupported on that host and the transaction must
not be applied.

Do not attempt to reconstruct arbitrary expressions by interpolating
untrusted JSON into nft syntax. The initial allowlist of restorable object
types and expression forms must be explicit, tested and deliberately small.
Anything outside that allowlist fails closed.

## 5. Verification and idempotence

After the restore batch, obtain a fresh ruleset and verify the exact result:

- prior state `absent`: the target table is absent;
- prior state `owned`: the complete canonical target-table object set equals
  the saved snapshot and the ownership marker is exact.

Only after this verification may the journal transition from
`ROLLING_BACK` to `ROLLED_BACK` with reason `rollback_verified`.

A repeated invocation must not blindly reapply a restore. It must inspect the
journal and live table first:

- `ROLLED_BACK`: return verified terminal success only after confirming the
  expected prior state still exists; do not mutate;
- `COMMITTED`: do not mutate;
- `PREPARED` or `ARMED` before an authoritative rollback decision: do not
  mutate;
- `ROLLBACK_REQUIRED`: acquire the lock, revalidate every precondition, then
  begin;
- `ROLLING_BACK`: resume only if durable progress proves exactly what was
  completed and the current table still matches an explicitly documented
  intermediate state. Otherwise fail locked.

If the nftables command fails, times out, returns malformed output, or the
post-restore verification differs, transition to `FAILED_LOCKED` where that
transition is still safely possible. Never report rollback success based only
on a zero exit code.

## 6. Process crash and concurrency model

- A single root-owned lock serializes confirmation, watchdog decisions and
  rollback.
- Lock acquisition is non-blocking; contention causes a safe retry, not a
  second worker.
- Journal transitions use compare-and-swap on transaction ID and expected
  state.
- The worker writes durable intent before mutation and durable verified
  completion after read-back.
- Temporary files are created exclusively, mode 0600, fsynced, atomically
  published and cleaned without following symlinks.
- A crash at any point must leave enough evidence to choose either a
  precisely verified resume path or `FAILED_LOCKED`; never infer success.

## 7. Required test matrix

The worker is not eligible for integration until tests cover:

- absent and owned prior snapshots;
- malformed, truncated, oversized and checksum-invalid journal/snapshot;
- mismatched transaction ID, snapshot ID, boot ID and schema;
- missing, foreign, unknown, duplicate or changed ownership marker;
- post-apply fingerprint mismatch and external table modification;
- unrelated tables changing without being touched;
- unsupported nftables objects and expressions;
- nftables check failure, apply failure, timeout and malformed read-back;
- crash before intent, after intent, during apply, after apply and before
  completion journal;
- concurrent confirmation, checker and rollback worker invocations;
- repeated invocation after a successful rollback;
- proof that no test path can issue `flush ruleset` or alter a foreign table.

Use fake command runners and synthetic rulesets for unit tests. Add a
disposable network-namespace integration test before any real-router test.
Runtime validation on FUTRO remains a separate required acceptance gate.

## 8. Implementation gates

1. Extend the journal contract and add strict validation tests (storage groundwork now exists; integration proof remains open).
2. Define and test canonical target-table fingerprinting (read-only helper exists).
3. Define the supported nftables object/expression allowlist and atomic batch
   semantics for the tested Debian Bookworm/nftables 1.0.6 subset (implemented
   and exercised in a disposable network namespace; other versions remain to be
   qualified).
4. Implement the read-only restore planner for absent and owned prior states
   (implemented; owned plans contain a strict atomic batch but authorize no apply).
5. Implement the isolated worker behind tests and a disabled-by-default
   systemd unit.
6. Test crash recovery, concurrency, service identity and namespace integration.
7. Only then consider broker integration and any firewall apply capability.

Until all gates pass, `application_allowed` must remain false,
`watchdog_armed` must remain false, and no firewall rules may be applied.


### Current implementation note – read-only rollback preflight

A new `lib/firewall_rollback_preflight.py` performs the first durable-evidence
check for a future worker. Under the shared transaction lock it reloads and
validates the `active.json` journal and transaction-bound snapshot, accepts
only `ROLLBACK_REQUIRED` with reason `deadline_expired` or `boot_changed`,
and captures a fresh fingerprint of the exactly owned table. The live
fingerprint must match the journal's post-apply evidence. It independently
checks that a deadline trigger is actually expired on the same boot, that
the journal transition timestamp is not earlier than the deadline and the
current clock has not moved behind that transition, or that a boot-change
trigger really has a different current kernel boot ID.

The verifier now also obtains a strict read-only `nft -j list ruleset`
capture and invokes the existing rollback planner. It returns either a
read-only exact-table removal plan (when the pre-transaction table was absent)
or a strict atomic restore batch (when the prior table was owned). The
check-only nftables boundary now accepts only the exact replacement form or a
single exact delete-table command for the `absent` case. The Debian
Bookworm/nftables 1.0.6 disposable namespace integration test checks this form
with `nft -c` without applying it, then reads the ruleset again to prove the
table remains present. The preflight also performs this check-only validation
before reporting success and rejects an unexpected result shape.
Both plan forms remain informational: no command is applied, both
authorization flags remain false, and the report explicitly sets
`rollback_worker_ready=false`. Unit coverage includes both prior-state branches and
proves that unrelated tables are not included in the restore batch.

The public journal creation API now accepts only a clean `PREPARED` record
with no fingerprint evidence. Active and rollback states must be reached
through validated transitions, not by creating a journal directly.

The public journal update API also refuses transitions out of
`ROLLBACK_REQUIRED` and `ROLLING_BACK`. Only the future worker/coordinator
path holding the shared transaction lock may use the internal locked transition
helper. This prevents a generic caller from marking rollback as started or
verified before the worker has performed and checked the corresponding work.

This preflight deliberately rejects `PREPARED`, `ARMED`, `COMMITTED`,
`ROLLING_BACK`, and terminal states. In particular, `ROLLING_BACK` is not
resumable yet because there is no durable progress record proving an
intermediate state. The result is informational only:
`rollback_allowed=False`, `application_allowed=False`,
`nftables_mutated=False`, and the journal remains unchanged. It may return an
inert restore batch as data, but never executes it. Unit tests cover both prior
states, identity mismatch, changed fingerprints, unsupported states/reasons,
trigger validation, and lock contention. This is not a rollback worker and
does not change the implementation gates above.

### Current implementation note – check-only worker boundary

`lib/firewall_rollback_worker.py` now provides
`run_firewall_rollback_worker_check()` as a narrow worker-facing boundary.
It calls the read-only preflight, independently validates every required
success/failure flag and the exact `nft -c -f -` result, and returns a reduced
report. The generated restore batch is deliberately not returned. Invalid,
incomplete, mismatched or mutation-claiming reports fail closed.

The wrapper does not change the journal, transition to `ROLLING_BACK`, invoke
nftables itself, create a systemd unit, or provide process/service isolation.
Its name describes the future worker boundary, not a rollback-capable service.
Unit tests cover the reduced report, rejected authorization/mutation flags,
incomplete check evidence, transaction mismatch, unsupported journal state and
preflight failure. The actual isolated service, crash-recovery protocol, idempotent resume and
post-restore verification remain open gates. Durable check-only attempt
progress is now implemented separately; it is not rollback recovery. Firewall apply remains disabled.


### Current implementation note – durable check-only progress storage

`lib/firewall_rollback_progress.py` adds a separate durable progress store
for worker-attempt evidence. Records are bound to canonical transaction and
attempt UUIDs, protected by a SHA-256 integrity envelope, stored in the
root-owned mode-0700 directory as mode-0600 files, and published atomically.
Reads and compare-and-swap phase changes use the shared kernel transaction
lock. Duplicate JSON keys, malformed records, checksum mismatches, symlinks,
hard links, unexpected ownership/modes, oversized files and stale CAS inputs
are rejected.

The deliberately limited phase set is `CHECK_STARTED`,
`CHECK_ONLY_VERIFIED`, and `FAILED_LOCKED`. There are no apply-started,
apply-finished, rollback-started, rollback-completed or resume phases.

The store is integrated into the check-only wrapper. Each invocation first
persists `CHECK_STARTED`; only a fully validated read-only preflight advances
to `CHECK_ONLY_VERIFIED`. Any preflight or report-validation failure attempts
to persist `FAILED_LOCKED`. If either progress write fails, the wrapper returns
a fail-closed error. A surviving `CHECK_STARTED` record is intentionally not
overwritten by a repeated attempt: automatic crash recovery and retry are not
implemented.

This progress record describes only the check attempt. It does not prove that
a firewall operation happened and cannot authorize nftables mutation, change
the watchdog journal, or recover an interrupted rollback. The worker remains
an in-process check-only wrapper, not an isolated service. Remaining gates include worker-level crash/retry tests, end-to-end concurrent
worker invocation tests, isolated service design, idempotent recovery and
post-restore verification. The progress store has a separate compare-and-swap
race test proving that only one concurrent phase transition succeeds. Firewall apply
remains disabled.
