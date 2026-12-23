# Firewall transaction lock

**Status: isolated infrastructure primitive. It is not yet integrated into the
firewall transaction coordinator and does not authorize firewall application.**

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

## Integration boundary

This primitive is currently standalone. Existing journal transitions still
use their own journal lock. No claim is made that preparation, confirmation,
watchdog decisions, nftables application, post-apply capture, evidence
persistence and rollback are serialized together.

Before any firewall apply capability is introduced, the transaction
coordinator must acquire this same transaction lock before its final
preflight and hold it continuously through apply, fresh post-apply capture,
durable evidence persistence and watchdog arming. All confirmation, checker
and rollback paths that can affect the same transaction must use the same
lock. Lock ordering must be documented and tested; nested acquisition of the
same flock through a second file descriptor must not be introduced.

Unit tests use temporary directories and separate processes. They do not
apply nftables rules or alter host networking. FUTRO acceptance remains a
separate gate.
