# Firewall rollback IPC service contract

**Status: check-only IPC listener, systemd entry point and disabled socket/service units are implemented. CI verifies unit syntax on Debian Bookworm, static contracts, unit tests and release packaging.**
**Not yet qualified:** real systemd socket-activation lifecycle, sandbox/capability profile, provisioning of persistent state directories, target Futro deployment, crash recovery for a future mutating rollback operation, and all firewall mutation. Check-only worker restart recovery is implemented; it never retries work or authorizes mutation.

This contract deliberately describes only the first non-mutating service. It
does not authorize a rollback worker or a firewall apply path.

## 1. Why the first service uses UID 0

The existing journal, snapshot, progress store and transaction lock enforce a
root-owned private state directory (UID 0, mode 0700) and default to
`expected_uid=0`. The current check-only worker also uses that same storage
contract. Introducing a separate service account now would require a
coordinated redesign of ownership, group access, atomic file replacement,
lock ownership and every reader/writer. Silently changing only the socket
permissions would not solve that problem.

Therefore the first IPC endpoint is intentionally root-only:

- service effective UID: **0**;
- service primary GID: **0**;
- accepted client UID: **0**, verified from kernel `SO_PEERCRED`;
- accepted client GID: **0**, verified from kernel `SO_PEERCRED`;
- socket directory: `/run/router-control`, root:root, mode **0700**;
- socket: `/run/router-control/rollback.sock`, root:root, mode **0600**;
- no supplementary group grants access;
- no TCP listener and no path, command, executable, nftables batch, UID,
  GID, capability or filesystem location supplied by the request.

This is a root-only local control endpoint, not a privilege-separated
unprivileged service. It is suitable only for the initial check-only operation.
The web GUI, optional modules and ordinary users must never receive access to
this socket. A future non-root service identity requires a separate storage
and privilege design before implementation.

## 2. First service scope

The server may accept exactly one operation: the existing schema-1
`check_only` request containing only a canonical transaction UUID.

The server must:

1. accept only an AF_UNIX stream connection;
2. obtain kernel peer credentials immediately after accept and reject any
   peer not matching UID 0 and GID 0;
3. set a finite per-connection timeout before any read or write;
4. read exactly one bounded frame using `receive_ipc_frame()`;
5. decode it with `decode_check_request()`;
6. invoke the check-only worker using only server-owned, fixed configuration
   for the snapshot and watchdog directories;
7. return the existing minimal `verified` envelope with the same transaction
   UUID only after validating the complete check-only report; on any error,
   close without sending diagnostics. The `failed_locked` response value is
   reserved until the worker can return explicit durable failure evidence;
8. close the connection after one request and one response.

Malformed input, identity mismatch, timeout, unexpected worker exception,
transaction mismatch or response failure must close the connection and fail
closed. No request may select paths, commands, modes, users or privileges.
The server must not return tracebacks, paths, journal contents, nftables
batches, secrets or detailed internal errors to the client.

The implemented `serve_check_only_listener()` accepts only the existing
`handle_check_only_connection()` protocol. It handles clients sequentially
(one active client maximum), uses a finite accept timeout so a stop event can
be observed, and isolates malformed/disconnected clients so one client does
not terminate the loop. The caller retains ownership of the listening socket
and is responsible for closing it after the function returns. The loop does
not create a socket path, change filesystem ownership, daemonize, or install a
systemd unit.

The server must not expose APPLY, ROLLBACK, RESUME, ARM, DISARM or arbitrary
command operations. The child process has a 35-second default timeout (60-second
hard maximum) and a 1 KiB response limit; it returns only a versioned verified
or failed_locked status. The parent sends a success response only after the
complete check-only report has passed validation. This is process lifecycle
isolation, not a systemd sandbox or privilege boundary.

## 3. systemd socket lifecycle

Prefer systemd socket activation over a self-managed filesystem socket for
the first implementation:

- one `Accept=no` listening stream socket;
- `ListenStream=/run/router-control/rollback.sock`;
- `SocketUser=root`, `SocketGroup=root`, `SocketMode=0600`;
- parent directory mode **0700**;
- service `User=root`, `Group=root` to match the current state-store
  ownership contract;
- service starts disabled and is not enabled or started by installation or
  upgrade;
- no fallback to a manually created socket if activation fails;
- stale socket cleanup is owned by systemd, not by an unsafe unlink routine
  in the service.

The library includes a bounded sequential `serve_check_only_listener()`
accept loop, validated systemd descriptor acquisition, and read-only checks of
the existing socket path's immediate parent and socket ownership/modes.
The service entry point consumes the systemd-activated descriptor; no fallback
socket is created. The unit files are included in release archives but remain
disabled. The service must not trust an environment variable or request field
to choose a different descriptor, socket path or state directory.

## 3.1 Implemented service entry point and fixed paths

The check-only systemd entry point is implemented in
`lib/firewall_rollback_ipc_service.py`. It accepts only the single
systemd-activated descriptor named `rollback`, verifies the fixed socket
path and root ownership/modes, installs SIGTERM/SIGINT stop handling, runs
the existing bounded sequential listener, and closes its duplicated
descriptor on every exit path. Activation failure is fatal; the process
never creates a fallback socket.

The production storage paths are now fixed as follows:

- snapshots (read-only to the service):
  `/var/lib/router-control/firewall-snapshots`;
- watchdog journal, transaction lock and check-only progress:
  `/var/lib/router-control/firewall-watchdog`.

Both directories must exist, be root-owned and have mode 0700. The release
now ships `tmpfiles.d/router-control.conf`, which declares creation of the
parent and both state directories with root ownership and mode 0700. On a
Debian installation the administrator/package installation step can apply
this declaration with `systemd-tmpfiles --create
/usr/lib/tmpfiles.d/router-control.conf` (or the distribution's installed
configuration path). This creates storage only: it does not enable or start
either IPC unit. Existing paths must still be inspected before provisioning;
a failed or ambiguous path check is a reason to stop, not to enable the
service.
The socket unit creates only its runtime parent directory
`/run/router-control` with mode 0700. The service unit is deliberately
not enabled by installation. The socket unit can be enabled explicitly by
an administrator after the directories and release files have been
provisioned. The service remains check-only and has no APPLY/ROLLBACK API.

The unit grants only CAP_NET_ADMIN for the nftables `-c` validation path
and limits writable persistent state to the watchdog directory. This is a
candidate hardening profile, not yet a qualified production sandbox:
Debian Bookworm/systemd runtime qualification, capability verification and
a proof that the service cannot mutate firewall state remain release gates.
The units are shipped disabled; do not enable them on the router before
those tests pass.

## 4. Initial systemd hardening profile

The first service must be read-only with respect to firewall state. Begin
with the following restrictions and qualify each one in an isolated Debian
Bookworm test before shipping a unit:

- `NoNewPrivileges=yes`;
- `ProtectSystem=strict`, `ProtectHome=yes`, `PrivateTmp=yes`;
- `ProtectKernelTunables=yes`, `ProtectKernelModules=yes`,
  `ProtectControlGroups=yes`;
- `RestrictSUIDSGID=yes`, `LockPersonality=yes`;
- empty `CapabilityBoundingSet=` and `AmbientCapabilities=` unless an
  isolated test proves a specific capability is indispensable; any exception
  needs a documented reason and a narrowly scoped follow-up review. The current
  unit uses the candidate exception `CapabilityBoundingSet=CAP_NET_ADMIN` for
  nftables check-only validation; it is not yet proven necessary or sufficient;
- explicit read-only paths and the smallest possible writable state path;
- restrict address families to those proven necessary (at minimum AF_UNIX
  for IPC and AF_NETLINK only if the nftables read/check path requires it);
- no shell interpreter in `ExecStart`, no shell command construction and no
  user-controlled executable arguments.

The current lock and progress implementations share the watchdog directory.
That means an initial writable-path allowance may be broader than the ideal
final design. Before enabling the service, split mutable progress/lock data
from immutable journal/snapshot data or document and test the exact writable
scope. `ProtectSystem=strict` alone is not proof of least privilege.

Do not add `PrivateNetwork=yes`: nftables read/check operations may need
host-kernel netlink access. Do not assume `nft -c` works without privileges;
measure the actual capability requirements in the target Debian environment.
A failed sandbox test means the service remains disabled.

## 5. Firewall and crash-safety boundary

The first server does not apply nftables rules, transition the watchdog
journal, arm a watchdog or perform rollback. It only calls the existing
check-only worker. If the supervisor remains alive, it waits until the child is terminated and
reaped, then changes a remaining `CHECK_STARTED` record to `FAILED_LOCKED`
under the transaction lock. It never retries the check. A later supervisor invocation checks the persisted worker PID, procfs starttime and boot ID. It closes the record as FAILED_LOCKED only when the original worker is proven gone; a matching live worker is preserved, and unreadable procfs evidence remains fail-closed. No check is retried and no firewall mutation is authorized.

No mutating worker may be added to this service merely by extending the IPC
operation enum. Actual rollback needs a separate reviewed design for
privilege separation, transaction-wide locking, durable APPLY/ROLLBACK
progress, crash recovery, idempotent resume and independent post-restore
verification. A future mutating broker must not inherit broad root access
just because this initial check-only endpoint does.

## 6. Remaining qualification gates

The library listener, one-request handler, kernel peer authorization,
spawn-based check-only supervisor, systemd entry point and disabled unit files
are implemented. CI now runs `systemd-analyze verify` against both unit files
on Debian Bookworm and verifies that the release archive contains the service,
socket and entry point. The remaining gates are runtime and security
qualification, not missing source integration:

1. provision the fixed state directories root-owned with mode 0700 through a
   reviewed installer/provisioning step; do not enable the units as part of it;
2. verify real systemd socket activation, descriptor passing and orderly stop
   in an isolated Debian Bookworm VM/container with systemd as PID 1;
3. verify root-only directory and socket ownership/modes, including rejection
   of symlink and pre-existing unsafe paths in that runtime environment;
4. verify kernel `SO_PEERCRED` UID/GID checks on accepted real Unix sockets;
5. prove the check-only service cannot mutate nftables or watchdog journal;
6. measure whether `CAP_NET_ADMIN` is necessary and sufficient for `nft -c`,
   and review all writable paths and sandbox directives;
7. retain the implemented check-only orphan recovery without automatic retry;
   design separate crash recovery for any future mutating rollback operation;
8. keep both socket and service disabled by default until all gates pass.

Passing these gates still does not enable firewall apply or actual rollback.
