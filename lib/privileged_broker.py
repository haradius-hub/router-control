#!/usr/bin/env python3
"""Fail-closed authorization policy for the future privileged broker.

This module deliberately does not execute commands or change system state.
The eventual broker must obtain the caller UID from a trusted transport
(e.g. SO_PEERCRED), then call authorize_action().
"""
from __future__ import annotations

import grp
import pwd
import os

from lib.access_control import resolve_role, capabilities_for_role

ACTION_CAPABILITIES = {
    "status": "view_status",
    "diagnostics": "view_diagnostics",
    "metrics": "read_metrics",
    "list_backups": "view_backups",
    "create_backup": "create_backup",
    "restore_backup": "restore_backup",
    "manage_network": "manage_network",
    "manage_users": "manage_users",
    "manage_notifications": "manage_notifications",
    "manage_docker": "manage_docker",
    "manage_vpn": "manage_vpn",
}


def authorize_action(action: str, *, uid: int) -> dict[str, object]:
    """Authorize one named action for a trusted, externally obtained UID."""
    capability = ACTION_CAPABILITIES.get(action)
    if capability is None:
        return {
            "authorized": False, "action": action,
            "reason": "unknown_action",
        }

    try:
        account = pwd.getpwuid(uid)
        if uid == 0:
            return {
                "authorized": True, "action": action,
                "capability": capability, "username": account.pw_name,
                "role": "admin", "reason": "allowed",
            }
        gids = os.getgrouplist(account.pw_name, account.pw_gid)
        groups = {grp.getgrgid(gid).gr_name for gid in gids}
    except (KeyError, OSError):
        return {
            "authorized": False, "action": action,
            "reason": "identity_unavailable",
        }

    role = resolve_role(account.pw_name, groups, uid=uid)
    allowed = capability in capabilities_for_role(role)
    return {
        "authorized": allowed,
        "action": action,
        "capability": capability,
        "username": account.pw_name,
        "role": role,
        "reason": "allowed" if allowed else "capability_denied",
    }
