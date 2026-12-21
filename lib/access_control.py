#!/usr/bin/env python3
"""Read-only OS-group based authorization policy for router-control."""
from __future__ import annotations

import argparse
import json
import os
import pwd
import grp
from typing import Iterable

ADMIN_GROUP = "router-control-admin"
OPERATOR_GROUP = "router-control-operator"
MONITOR_GROUP = "router-control-monitor"

ROLE_CAPABILITIES = {
    "admin": (
        "view_status", "view_diagnostics", "read_metrics", "view_backups",
        "create_backup", "restore_backup", "manage_network", "manage_users",
        "manage_notifications", "manage_docker", "manage_vpn",
    ),
    "operator": (
        "view_status", "view_diagnostics", "read_metrics", "view_backups",
        "create_backup",
    ),
    "monitor": ("view_status", "view_diagnostics", "read_metrics"),
    "none": (),
}


def resolve_role(username: str, groups: Iterable[str], *, uid: int | None = None) -> str:
    """Resolve the strongest explicitly assigned role; unknown users get no access."""
    if uid == 0:
        return "admin"
    membership = set(groups)
    if ADMIN_GROUP in membership:
        return "admin"
    if OPERATOR_GROUP in membership:
        return "operator"
    if MONITOR_GROUP in membership:
        return "monitor"
    return "none"


def capabilities_for_role(role: str) -> tuple[str, ...]:
    """Return capabilities for a known role; unknown roles fail closed."""
    return ROLE_CAPABILITIES.get(role, ())


def current_access() -> dict[str, object]:
    """Resolve the current Unix account from NSS without changing system state."""
    uid = os.getuid()
    account = pwd.getpwuid(uid)
    gids = os.getgrouplist(account.pw_name, account.pw_gid)
    group_names = {
        entry.gr_name for gid in gids
        for entry in [grp.getgrgid(gid)]
    }
    role = resolve_role(account.pw_name, group_names, uid=uid)
    return {
        "username": account.pw_name,
        "uid": uid,
        "role": role,
        "groups": sorted(group_names),
        "capabilities": list(capabilities_for_role(role)),
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", metavar="CAPABILITY", help="ověří oprávnění aktuálního účtu")
    args = parser.parse_args()
    access = current_access()
    print(json.dumps(access, ensure_ascii=False, sort_keys=True))
    if args.check:
        return 0 if args.check in access["capabilities"] else 3
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
