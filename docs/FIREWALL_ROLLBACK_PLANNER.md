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
