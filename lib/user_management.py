#!/usr/bin/env python3
"""Root-only management of router-control Unix-group roles.

This manages supplementary group membership only. It does not grant sudo,
edit sudoers, or bypass the root-only router-menu boundary.
"""
from __future__ import annotations

import argparse
import grp
import json
import os
import pwd
import re
import subprocess
from typing import Callable

ROLE_GROUPS = {
    "admin": "router-control-admin",
    "operator": "router-control-operator",
    "monitor": "router-control-monitor",
}
MANAGED_GROUPS = tuple(ROLE_GROUPS.values())
TRANSPORT_GROUP = "router-control-broker"
ALL_MANAGED_GROUPS = (*MANAGED_GROUPS, TRANSPORT_GROUP)
USERNAME_RE = re.compile(r"^[a-z_][a-z0-9_-]*[$]?$")


class UserManagementError(RuntimeError):
    pass


def _run(command: list[str], runner: Callable = subprocess.run) -> None:
    try:
        result = runner(command, check=False, capture_output=True, text=True)
    except OSError as exc:
        raise UserManagementError(f"Nelze spustit {command[0]}: {exc}") from exc
    if result.returncode:
        detail = (result.stderr or result.stdout or "").strip()
        raise UserManagementError(detail or f"Příkaz {command[0]} skončil chybou.")


def _require_root(uid: int | None = None) -> None:
    if (os.getuid() if uid is None else uid) != 0:
        raise UserManagementError("Správa rolí vyžaduje root.")


def _account(username: str):
    if not USERNAME_RE.fullmatch(username):
        raise UserManagementError("Neplatný formát uživatelského jména.")
    try:
        account = pwd.getpwnam(username)
    except KeyError as exc:
        raise UserManagementError("Uživatelský účet na tomto systému neexistuje.") from exc
    if account.pw_uid == 0:
        raise UserManagementError("Roli účtu root nelze měnit.")
    return account


def _ensure_groups(runner: Callable = subprocess.run) -> None:
    for group_name in ALL_MANAGED_GROUPS:
        try:
            grp.getgrnam(group_name)
        except KeyError:
            _run(["groupadd", "--system", group_name], runner)


def _member_groups(username: str, primary_gid: int) -> set[str]:
    gids = set(os.getgrouplist(username, primary_gid))
    names = set()
    for gid in gids:
        try:
            names.add(grp.getgrgid(gid).gr_name)
        except KeyError:
            continue
    return names


def list_users() -> list[dict[str, str]]:
    users = []
    for account in sorted(pwd.getpwall(), key=lambda item: item.pw_name):
        if account.pw_uid == 0 or account.pw_uid < 1000:
            continue
        # Do not present service accounts as interactive users.
        if account.pw_shell in ("/usr/sbin/nologin", "/sbin/nologin", "/bin/false"):
            continue
        groups = _member_groups(account.pw_name, account.pw_gid)
        role = next((name for name, group in ROLE_GROUPS.items() if group in groups), "none")
        users.append({"username": account.pw_name, "role": role})
    return users


def assign_role(username: str, role: str, *, confirm: bool = False,
                runner: Callable = subprocess.run, uid: int | None = None) -> dict[str, str]:
    _require_root(uid)
    account = _account(username)
    if role not in ROLE_GROUPS and role != "none":
        raise UserManagementError("Neznámá role.")
    if not confirm:
        raise UserManagementError("Změna vyžaduje explicitní potvrzení.")
    _ensure_groups(runner)
    original = _member_groups(username, account.pw_gid)
    desired_group = ROLE_GROUPS.get(role)
    desired_groups = {desired_group, TRANSPORT_GROUP} if desired_group else set()
    try:
        for group_name in ALL_MANAGED_GROUPS:
            if group_name in original and group_name not in desired_groups:
                _run(["gpasswd", "-d", username, group_name], runner)
        for group_name in ALL_MANAGED_GROUPS:
            if group_name in desired_groups and group_name not in original:
                _run(["usermod", "-a", "-G", group_name, username], runner)
    except UserManagementError as exc:
        # Reconcile only actual differences; gpasswd -d on a non-member can fail.
        try:
            current = _member_groups(username, account.pw_gid)
            for group_name in ALL_MANAGED_GROUPS:
                if group_name in current and group_name not in original:
                    _run(["gpasswd", "-d", username, group_name], runner)
                elif group_name in original and group_name not in current:
                    _run(["usermod", "-a", "-G", group_name, username], runner)
        except UserManagementError as rollback_exc:
            raise UserManagementError(
                f"Změna role selhala ({exc}); obnova původních skupin také selhala ({rollback_exc})."
            ) from exc
        raise UserManagementError(f"Změna role selhala; původní role byla obnovena: {exc}") from exc
    return {"username": username, "role": role}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="action", required=True)
    sub.add_parser("list", help="vypíše běžné účty a jejich role")
    assign = sub.add_parser("assign", help="přiřadí roli existujícímu účtu")
    assign.add_argument("username")
    assign.add_argument("role", choices=(*ROLE_GROUPS, "none"))
    assign.add_argument("--confirm", action="store_true")
    args = parser.parse_args()
    try:
        if args.action == "list":
            _require_root()
            print(json.dumps(list_users(), ensure_ascii=False, sort_keys=True))
        else:
            result = assign_role(args.username, args.role, confirm=args.confirm)
            print(json.dumps(result, ensure_ascii=False, sort_keys=True))
    except UserManagementError as exc:
        parser.exit(2, f"CHYBA správy uživatelů: {exc}\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
