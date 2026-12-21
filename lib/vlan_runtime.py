#!/usr/bin/env python3
"""Explicit, ownership-tracked runtime lifecycle for the WAN VLAN interface."""
from __future__ import annotations

import json
import os
import re
import stat
import subprocess
import tempfile
from pathlib import Path
from typing import Any, Callable

try:
    from .network_config import load_plan
except ImportError:
    from network_config import load_plan


class VLANError(RuntimeError):
    """A safe VLAN operation could not be completed."""


Runner = Callable[..., subprocess.CompletedProcess[str]]


def _run(command: list[str], runner: Runner) -> subprocess.CompletedProcess[str]:
    try:
        result = runner(command, capture_output=True, text=True, check=False, timeout=10)
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise VLANError(f"Příkaz ip se nepodařilo bezpečně dokončit: {exc}") from exc
    if result.returncode != 0:
        detail = (result.stderr or result.stdout or "bez podrobností").strip()
        raise VLANError(f"Příkaz ip selhal: {detail[:300]}")
    return result


def _link_info(name: str, *, runner: Runner) -> dict[str, Any] | None:
    result = runner(["ip", "-j", "-d", "link", "show", "dev", name],
                    capture_output=True, text=True, check=False, timeout=10)
    if result.returncode != 0:
        return None
    try:
        data = json.loads(result.stdout)
    except (TypeError, json.JSONDecodeError) as exc:
        raise VLANError("Příkaz ip vrátil neplatná JSON data.") from exc
    if not isinstance(data, list) or len(data) != 1 or not isinstance(data[0], dict):
        raise VLANError("Příkaz ip vrátil neočekávaný popis rozhraní.")
    return data[0]


def _vlan_identity(info: dict[str, Any] | None) -> tuple[str | None, int | None]:
    if not info:
        return None, None
    linkinfo = info.get("linkinfo")
    if not isinstance(linkinfo, dict) or linkinfo.get("info_kind") != "vlan":
        return None, None
    data = linkinfo.get("info_data")
    if not isinstance(data, dict):
        return None, None
    parent = info.get("link")
    vlan_id = data.get("id")
    return (parent if isinstance(parent, str) else None,
            vlan_id if isinstance(vlan_id, int) and not isinstance(vlan_id, bool) else None)


def _load_state(path: Path, *, require_root: bool = True) -> dict[str, Any] | None:
    if not path.exists() and not path.is_symlink():
        return None
    if path.is_symlink() or not path.is_file():
        raise VLANError("Evidence spravované VLAN není bezpečný běžný soubor.")
    info = path.stat()
    if stat.S_IMODE(info.st_mode) != 0o600 or (require_root and info.st_uid != 0):
        raise VLANError("Evidence spravované VLAN musí vlastnit root a mít práva 600.")
    try:
        state = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise VLANError("Evidence spravované VLAN je nečitelná nebo poškozená.") from exc
    if not isinstance(state, dict) or state.get("schema_version") != 1:
        raise VLANError("Evidence spravované VLAN má neznámé schéma.")
    return state


def _save_state(path: Path, state: dict[str, Any]) -> None:
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    if path.parent.is_symlink() or not path.parent.is_dir():
        raise VLANError("Adresář evidence VLAN není bezpečný.")
    os.chmod(path.parent, 0o700)
    fd, temporary = tempfile.mkstemp(prefix=".managed-vlan.", dir=path.parent, text=True)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as stream:
            json.dump(state, stream, ensure_ascii=False, indent=2)
            stream.write("\n")
            stream.flush()
            os.fsync(stream.fileno())
        os.chmod(temporary, 0o600)
        os.replace(temporary, path)
        os.chmod(path, 0o600)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)


def _remove_state(path: Path) -> None:
    if path.is_symlink() or (path.exists() and not path.is_file()):
        raise VLANError("Evidence VLAN není bezpečný běžný soubor.")
    if path.exists():
        path.unlink()


def _validate_plan(plan_path: str | Path, sysfs_root: str | Path) -> tuple[str, str, int, str]:
    plan = load_plan(plan_path)
    wan = plan["wan"]
    if wan.get("ipv4_mode") != "pppoe":
        raise VLANError("WAN plán není nastaven na PPPoE.")
    vlan_id = wan.get("vlan_id")
    if isinstance(vlan_id, bool) or not isinstance(vlan_id, int) or not 1 <= vlan_id <= 4094:
        raise VLANError("V IP plánu není platné WAN VLAN ID.")
    iface = wan["interface"]
    if not re.fullmatch(r"[A-Za-z0-9_.:-]{1,15}", iface):
        raise VLANError("Název WAN rozhraní v plánu není platný.")
    expected_mac = wan["mac"].lower()
    physical = Path(sysfs_root) / iface
    if not physical.is_dir() or not (physical / "device").exists():
        raise VLANError(f"Fyzický WAN port {iface} neexistuje.")
    try:
        current_mac = (physical / "address").read_text(encoding="ascii").strip().lower()
    except OSError as exc:
        raise VLANError("MAC adresu WAN portu nelze přečíst.") from exc
    if current_mac != expected_mac:
        raise VLANError("MAC adresa WAN portu neodpovídá uloženému IP plánu.")
    return iface, expected_mac, vlan_id, f"rc-wan-{vlan_id}"


def inspect_vlan(
    plan_path: str | Path, *, state_path: str | Path = "/var/lib/router-control/managed-vlans.json",
    sysfs_root: str | Path = "/sys/class/net", runner: Runner = subprocess.run,
    require_root: bool = True,
) -> dict[str, Any]:
    iface, mac, vlan_id, name = _validate_plan(plan_path, sysfs_root)
    info = _link_info(name, runner=runner)
    if info is None:
        return {"exists": False, "name": name, "parent": iface, "vlan_id": vlan_id, "managed": False}
    parent, actual_id = _vlan_identity(info)
    state = _load_state(Path(state_path), require_root=require_root)
    managed = bool(state and state.get("interface") == name and state.get("parent") == iface
                   and state.get("parent_mac") == mac and state.get("vlan_id") == vlan_id)
    return {"exists": True, "name": name, "parent": parent, "vlan_id": actual_id,
            "managed": managed, "matches_plan": parent == iface and actual_id == vlan_id}


def create_vlan(
    plan_path: str | Path, *, state_path: str | Path = "/var/lib/router-control/managed-vlans.json",
    sysfs_root: str | Path = "/sys/class/net", runner: Runner = subprocess.run,
    require_root: bool = True,
) -> str:
    iface, mac, vlan_id, name = _validate_plan(plan_path, sysfs_root)
    state_file = Path(state_path)
    state = _load_state(state_file, require_root=require_root)
    existing = _link_info(name, runner=runner)
    if existing is not None:
        parent, actual_id = _vlan_identity(existing)
        if (state and state.get("interface") == name and state.get("parent") == iface
                and state.get("parent_mac") == mac and state.get("vlan_id") == vlan_id
                and parent == iface and actual_id == vlan_id):
            return f"VLAN {name} již existuje a je evidována jako spravovaná."
        raise VLANError(f"Rozhraní {name} již existuje. Nebylo převzato ani změněno.")
    if state is not None:
        raise VLANError("Evidence jiné spravované VLAN již existuje; nejprve ji bezpečně vyřešte.")
    created = False
    try:
        _run(["ip", "link", "add", "link", iface, "name", name, "type", "vlan", "id", str(vlan_id)], runner)
        created = True
        verified = _link_info(name, runner=runner)
        parent, actual_id = _vlan_identity(verified)
        if parent != iface or actual_id != vlan_id:
            raise VLANError("Nové VLAN rozhraní neodpovídá požadovanému rodiči a VLAN ID.")
        _run(["ip", "link", "set", "dev", name, "up"], runner)
        _save_state(state_file, {"schema_version": 1, "interface": name, "parent": iface,
                                 "parent_mac": mac, "vlan_id": vlan_id})
    except Exception as exc:
        if created:
            current = _link_info(name, runner=runner)
            parent, actual_id = _vlan_identity(current)
            if parent == iface and actual_id == vlan_id:
                try:
                    _run(["ip", "link", "delete", "dev", name], runner)
                except VLANError as rollback_exc:
                    raise VLANError(f"{exc}; rollback VLAN se nezdařil: {rollback_exc}") from exc
        if isinstance(exc, VLANError):
            raise
        raise VLANError(f"VLAN se nepodařilo bezpečně vytvořit: {exc}") from exc
    return f"VLAN {name} byla vytvořena a zapnuta."


def remove_vlan(
    plan_path: str | Path, *, state_path: str | Path = "/var/lib/router-control/managed-vlans.json",
    sysfs_root: str | Path = "/sys/class/net", runner: Runner = subprocess.run,
    require_root: bool = True,
) -> str:
    iface, mac, vlan_id, name = _validate_plan(plan_path, sysfs_root)
    state_file = Path(state_path)
    state = _load_state(state_file, require_root=require_root)
    if not state or state.get("interface") != name or state.get("parent") != iface \
            or state.get("parent_mac") != mac or state.get("vlan_id") != vlan_id:
        raise VLANError("VLAN není v evidenci router-control. Odstranění bylo odmítnuto.")
    current = _link_info(name, runner=runner)
    if current is None:
        _remove_state(state_file)
        return f"VLAN {name} již neexistuje; zastaralá evidence byla odstraněna."
    parent, actual_id = _vlan_identity(current)
    if parent != iface or actual_id != vlan_id:
        raise VLANError("Aktuální VLAN neodpovídá evidenci. Nebyla odstraněna.")
    _run(["ip", "link", "delete", "dev", name], runner)
    _remove_state(state_file)
    return f"Spravovaná VLAN {name} byla odstraněna."


def main() -> int:
    import argparse
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("inspect", "create", "remove"))
    parser.add_argument("plan")
    parser.add_argument("--confirm", action="store_true", help="povinné potvrzení pro create/remove")
    args = parser.parse_args()
    try:
        if args.action == "inspect":
            print(json.dumps(inspect_vlan(args.plan), ensure_ascii=False, indent=2))
        elif not args.confirm:
            raise VLANError("Akce create/remove vyžaduje explicitní přepínač --confirm.")
        elif args.action == "create":
            print(create_vlan(args.plan))
        else:
            print(remove_vlan(args.plan))
        return 0
    except (VLANError, OSError, ValueError) as exc:
        print(f"VLAN: {exc}")
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
