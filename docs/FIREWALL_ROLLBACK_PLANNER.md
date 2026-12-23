# Firewall rollback planner

**Status: read-only planning groundwork. No nftables command is emitted or run.**

The first planner supports one narrowly defined prior state: the target table
was absent before the transaction. It requires a valid snapshot bound to the
transaction, snapshot ID and boot ID, plus post-apply fingerprint evidence
matching a fresh current ruleset. It also requires the exact supported
ownership marker.

The resulting plan describes removal of only
`inet router_control_zones`. It deliberately contains no nftables script,
does not authorize application, and does not claim rollback readiness.

A snapshot whose prior state was `owned` is rejected. Generic nftables JSON
cannot safely be converted back into syntax by interpolation. Before this
case can be supported, the project needs an explicit allowlist for object
types and expression forms, canonical round-trip tests, and a verified atomic
batch strategy on the minimum supported nftables version.

The future worker must repeat every check under the shared transaction lock
immediately before mutation, verify the result after mutation, and fail locked
on any discrepancy. This planner is not that worker.

## Current expression allowlist groundwork

The module lib/firewall_zones_restore.py now provides a read-only canonicalizer
for the first deliberately small restore subset. It accepts exactly one owned
inet router_control_zones table, one regular zone_forward chain, and
allowlisted rules. The supported rule forms are the generated
established/related accept and invalid drop baseline, interface-name matches,
TCP/UDP destination-port matches, ICMP/ICMPv6 L4 protocol matches, accept
verdicts, and the final default drop.

The canonicalizer preserves rule order, removes runtime handles, rejects
hooked chains, foreign objects, unknown fields, unsupported expressions,
invalid interface/port values, duplicate baseline rules, and a missing or
misplaced default drop. It validates and serializes data only: it does not
emit nftables commands, run nft, authorize restore, or mutate the firewall.

This is not yet a complete nftables restore format. The supported subset must
still be checked against real nftables JSON captured on the minimum supported
Debian/nftables versions and exercised in a disposable network namespace.
Atomic batch semantics and the isolated rollback worker remain unimplemented.
