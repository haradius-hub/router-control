# Firewall transaction lock

**Status: integrated into transaction preparation, PREPARED-state verification,
journal creation, journal transitions and read-only watchdog evaluation. Firewall application
remains disabled.**

The module `lib/firewall_transaction_lock.py` provides one persistent lock
file in the secured watchdog state directory. Exclusivity is provided by the
kernel's `flock(LOCK_EX | LOCK_NB)`, not by the existence of the file.
The lock is released automatically when the process closes the descriptor or
exits, including an abnormal process exit.

The primitive:

- requires the expected effective UID and a directory owned by that UID with
  mode `0700`;
- opens the directory and lock file without following symlinks;
- requires a regular, singly linked, correctly owned `0600` lock file;
- verifies that the directory entry still identifies the opened inode after
  lock acquisition;
- supports immediate non-blocking acquisition or a bounded monotonic timeout
  (maximum 30 seconds);
- fails closed on contention, unsafe metadata, or acquisition errors.

The lock file is intentionally persistent. It is not a stale-lock indicator;
kernel lock ownership is authoritative. Do not delete or replace the file
while the service is running.

## Current integration

Both public coordinator entry points acquire the same transaction lock in the
watchdog state directory:

- `prepare_firewall_transaction()` holds it across snapshot creation,
  snapshot read-back, PREPARED journal creation and journal read-back.
- `verify_prepared_transaction_live_state()` holds it across journal and
  snapshot reads and the fresh read-only nftables fingerprint capture.

Invalid input is rejected before the lock file is created. Lock contention or
unsafe lock metadata fails closed and is surfaced as
`FirewallTransactionError`. Integration tests verify that preparation does
not write a snapshot/journal while the lock is held and that live verification
does not run nftables capture while the lock is held.

## Journal creation, transitions and watchdog checker

Create-only journal writes now acquire the transaction lock as well. The
transaction preparation coordinator, which already owns that lock, calls the
private locked helper instead of acquiring the same kernel lock through a
second file descriptor. This keeps the lock order consistent and closes the
unserialized journal-creation entry point.

## Journal transitions and watchdog checker

`update_watchdog_journal()` now acquires the transaction lock before opening
the per-journal lock. It holds both locks through compare-and-swap validation,
atomic replacement and directory `fsync`. The required order is transaction
lock → journal lock. If the transaction lock is busy or unsafe, no journal
lock is opened and no journal bytes are changed.

The watchdog checker also acquires the transaction lock before reading or
evaluating the journal. If another transaction owns the lock, the checker
returns `FAILED_LOCKED` with `transaction_lock_unavailable`; it does not make
a decision from a potentially stale journal. The systemd timer can retry on
its next run.

The internal locked helper exists for a future coordinator that already owns
the transaction lock. Such a caller must use that helper rather than calling
the public wrapper and re-entering the kernel lock through a second file
descriptor. The helper is an internal API and must not be exposed to UI or
untrusted requests.

## Remaining integration boundary

This is not yet transaction-wide serialization. Future nftables application, post-apply capture, evidence persistence and
rollback do not yet form one complete transaction under this lock. The
existing journal lock remains separate and is acquired only after the
transaction lock.

Before any firewall apply capability is introduced, the coordinator must
acquire this same transaction lock before final preflight and hold it
continuously through apply, fresh post-apply capture, durable evidence
persistence and watchdog arming. Confirmation, checker and rollback paths
that can affect the same transaction must also use the same lock. Establish
and test one lock order: transaction lock first, journal lock second. No path
may acquire the transaction lock while already holding the journal lock, and
nested acquisition of the transaction lock through another file descriptor
must not be introduced.

Unit tests use temporary directories and separate processes. They do not
apply nftables rules or alter host networking. FUTRO acceptance remains a
separate gate.


## ARMED transition boundary

The public journal transition API now refuses PREPARED → ARMED. A caller
cannot make a journal active merely by supplying a syntactically valid
fingerprint dictionary. Only the future transaction coordinator may use the
internal lock-held transition after it has verified a live fingerprint and
independently established that the rollback worker is ready. This repository
does not yet implement that coordinator or worker, so public arming remains
unavailable and firewall application remains disabled.
