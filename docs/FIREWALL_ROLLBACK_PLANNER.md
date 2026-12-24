# Firewall rollback planner

**Status: read-only planning groundwork. No rollback worker is implemented and no
plan authorizes application.**

The planner supports two explicitly bounded prior states:

- `absent`: describes removal of only `inet router_control_zones`;
- `owned`: returns a deterministic atomic `nft -f` batch that deletes and
  recreates only `inet router_control_zones` from the validated snapshot.

Both paths require a valid snapshot bound to the transaction, snapshot ID and
boot ID, plus post-apply fingerprint evidence matching a fresh current ruleset
and the exact ownership marker. The planner does not emit nftables commands for
execution: the owned-table batch is returned as inert data, never executed by
the planner, and does not authorize mutation.

## Restore format

The module `lib/firewall_zones_restore.py` provides a strict canonicalizer for
one owned inet table, one regular `zone_forward` chain and a deliberately small
rule allowlist: established/related accept, invalid drop, interface matches,
TCP/UDP destination-port sets, ICMP/ICMPv6 L4 matches, accept verdicts and the
final default drop.

The module `lib/firewall_zones_restore_batch.py` translates only that
canonical form into a deterministic, bounded batch. It never interpolates
unvalidated snapshot data, runs nft, or changes live state. Unit tests reject
unsupported expressions and verify the batch contains no `flush ruleset` or
foreign-table operation.

The Debian Bookworm/nftables 1.0.6 disposable-network-namespace integration test
now applies the generated batch to the isolated test table and reads the
resulting ruleset back. It verifies that the canonical owned-table snapshot is
reproduced. This proves the batch syntax and atomic table replacement for the
tested subset/version, not the safety of a production worker.

## Still required

The future worker must repeat every check under the shared transaction lock
immediately before mutation, verify the result after mutation, and fail locked
on any discrepancy. It still needs durable intent/progress, service identity
proof, crash recovery, idempotence, concurrency controls, bounded execution,
post-restore fingerprint verification and systemd integration. The watchdog
must remain unarmed and firewall application disabled until those gates pass.
