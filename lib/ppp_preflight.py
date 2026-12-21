#!/usr/bin/env python3
"""Read-only PPPoE readiness checks; never starts pppd or changes networking."""
from __future__ import annotations

import argparse
import glob
import os
import re
import shutil
import stat
import sys
from dataclasses import dataclass
from pathlib import Path

try:
    from .network_config import load_plan
    from .ppp_peer import PEER_DIR_NAME, PEER_FILE_NAME, render_peer_config
    from .ppp_secrets import PPPD_DIR, CredentialsError, load_saved_username
except ImportError:  # Direct execution: python3 lib/ppp_preflight.py
    from network_config import load_plan
    from ppp_peer import PEER_DIR_NAME, PEER_FILE_NAME, render_peer_config
    from ppp_secrets import PPPD_DIR, CredentialsError, load_saved_username


@dataclass(frozen=True)
class Check:
    status: str
    label: str
    detail: str


def _plugin_candidates() -> list[Path]:
    patterns = (
        "/usr/lib/pppd/*/rp-pppoe.so",
        "/usr/lib/*/pppd/*/rp-pppoe.so",
        "/lib/pppd/*/rp-pppoe.so",
    )
    return [Path(item) for pattern in patterns for item in glob.glob(pattern)]


def _read_peer_file(ppp_dir: Path, *, require_root: bool) -> str:
    directory_flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)
    try:
        ppp_fd = os.open(ppp_dir, directory_flags)
    except OSError as exc:
        raise CredentialsError("Adresář PPP konfigurace nelze bezpečně otevřít.") from exc
    peers_fd = -1
    try:
        ppp_info = os.fstat(ppp_fd)
        if not stat.S_ISDIR(ppp_info.st_mode) or (require_root and ppp_info.st_uid != 0):
            raise CredentialsError("Adresář PPP konfigurace není bezpečný.")
        try:
            peers_fd = os.open(PEER_DIR_NAME, directory_flags, dir_fd=ppp_fd)
        except OSError as exc:
            raise CredentialsError("Adresář /etc/ppp/peers chybí nebo není bezpečný.") from exc
        peers_info = os.fstat(peers_fd)
        if not stat.S_ISDIR(peers_info.st_mode) or peers_info.st_mode & 0o022:
            raise CredentialsError("Adresář PPP peer profilů má nebezpečná oprávnění.")
        if require_root and peers_info.st_uid != 0:
            raise CredentialsError("Adresář PPP peer profilů musí vlastnit root.")
        try:
            fd = os.open(PEER_FILE_NAME, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0), dir_fd=peers_fd)
        except OSError as exc:
            raise CredentialsError("PPP peer profil chybí nebo jej nelze bezpečně otevřít.") from exc
        try:
            info = os.fstat(fd)
            if not stat.S_ISREG(info.st_mode) or stat.S_IMODE(info.st_mode) != 0o600:
                raise CredentialsError("PPP peer profil musí být běžný soubor s právy 600.")
            if require_root and info.st_uid != 0:
                raise CredentialsError("PPP peer profil musí vlastnit root.")
            chunks: list[bytes] = []
            while True:
                chunk = os.read(fd, 65536)
                if not chunk:
                    break
                chunks.append(chunk)
            try:
                return b"".join(chunks).decode("utf-8")
            except UnicodeDecodeError as exc:
                raise CredentialsError("PPP peer profil není platný UTF-8 text.") from exc
        finally:
            os.close(fd)
    finally:
        if peers_fd >= 0:
            os.close(peers_fd)
        os.close(ppp_fd)


def run_preflight(
    plan_path: str | Path,
    *,
    ppp_dir: str | Path = PPPD_DIR,
    sysfs_root: str | Path = "/sys/class/net",
    proc_vlan_root: str | Path = "/proc/net/vlan",
    pppd_path: str | Path | None = None,
    plugin_paths: list[str | Path] | None = None,
    require_root: bool = True,
) -> list[Check]:
    """Return readiness results without invoking network-management commands."""
    checks: list[Check] = []

    def add(status: str, label: str, detail: str) -> None:
        checks.append(Check(status, label, detail))

    try:
        plan = load_plan(plan_path)
    except (OSError, ValueError, CredentialsError) as exc:
        return [Check("FAIL", "IP plán", f"Nelze bezpečně načíst nebo ověřit plán: {exc}")]

    wan = plan["wan"]
    if wan.get("ipv4_mode") != "pppoe":
        return [Check("FAIL", "WAN režim", "Uložený plán není nastaven na PPPoE.")]

    iface = wan["interface"]
    expected_mac = wan["mac"].lower()
    interface_path = Path(sysfs_root) / iface
    if not interface_path.is_dir() or not (interface_path / "device").exists():
        add("FAIL", "Fyzický WAN port", f"Rozhraní {iface} neexistuje nebo není fyzickou kartou.")
    else:
        try:
            current_mac = (interface_path / "address").read_text(encoding="ascii").strip().lower()
        except OSError:
            current_mac = ""
        if current_mac != expected_mac:
            add("FAIL", "Identita WAN portu", f"MAC adresa rozhraní {iface} neodpovídá uloženému plánu.")
        else:
            add("PASS", "Identita WAN portu", f"Rozhraní {iface} a jeho MAC adresa odpovídají plánu.")
        try:
            carrier = (interface_path / "carrier").read_text(encoding="ascii").strip()
        except OSError:
            carrier = "unknown"
        if carrier == "1":
            add("PASS", "Fyzické spojení", f"Port {iface} hlásí připojený kabel/link.")
        elif carrier == "0":
            add("WARN", "Fyzické spojení", f"Port {iface} nyní nehlásí aktivní link; zkontrolujte kabel a modem/ONT.")
        else:
            add("WARN", "Fyzické spojení", f"Stav linku portu {iface} se nepodařilo spolehlivě zjistit.")

    vlan_id = wan.get("vlan_id")
    if vlan_id is not None:
        vlan_iface = f"rc-wan-{vlan_id}"
        vlan_file = Path(proc_vlan_root) / vlan_iface
        try:
            vlan_text = vlan_file.read_text(encoding="utf-8")
        except OSError:
            add("FAIL", "WAN VLAN", f"Rozhraní {vlan_iface} není aktivní nebo jeho VLAN údaje nelze ověřit.")
        else:
            vid_match = re.search(r"\bVID:\s*(\d+)", vlan_text)
            parent_match = re.search(r"(?m)^\s*Device:\s*(\S+)", vlan_text)
            vid_ok = bool(vid_match and vid_match.group(1) == str(vlan_id))
            parent_ok = bool(parent_match and parent_match.group(1) == iface)
            if vid_ok and parent_ok:
                add("PASS", "WAN VLAN", f"{vlan_iface} má VLAN ID {vlan_id} a rodičovský port {iface}.")
            else:
                add("FAIL", "WAN VLAN", f"{vlan_iface} neodpovídá očekávanému VLAN ID nebo rodičovskému portu {iface}.")

    resolved_pppd = str(pppd_path) if pppd_path is not None else shutil.which("pppd")
    if not resolved_pppd or not Path(resolved_pppd).is_file() or not os.access(resolved_pppd, os.X_OK):
        add("FAIL", "pppd", "Spustitelný program pppd nebyl nalezen. Nainstalujte balíček ppp.")
    else:
        add("PASS", "pppd", "Program pppd je nainstalovaný a spustitelný.")

    candidates = [Path(item) for item in plugin_paths] if plugin_paths is not None else _plugin_candidates()
    plugin = next((item for item in candidates if item.is_file()), None)
    if plugin is None:
        add("FAIL", "rp-pppoe plugin", "Plugin rp-pppoe.so nebyl nalezen. Ověřte instalaci balíčku ppp.")
    else:
        add("PASS", "rp-pppoe plugin", f"Plugin rp-pppoe.so je dostupný ({plugin}).")

    try:
        username = load_saved_username(ppp_dir=ppp_dir, require_root=require_root)
        add("PASS", "PPPoE přihlašovací údaje", "PAP, CHAP a zabezpečený soubor s heslem jsou čitelné a vzájemně konzistentní.")
    except (CredentialsError, OSError, ValueError) as exc:
        username = ""
        add("FAIL", "PPPoE přihlašovací údaje", str(exc))

    if username:
        peer_path = Path(ppp_dir) / PEER_DIR_NAME / PEER_FILE_NAME
        try:
            peer_content = _read_peer_file(Path(ppp_dir), require_root=require_root)
            expected_peer = render_peer_config(plan, username)
            if peer_content != expected_peer:
                add("FAIL", "PPP peer profil", "Profil chybí, neodpovídá uloženému IP plánu nebo byl ručně změněn. Připravte jej znovu.")
            else:
                add("PASS", "PPP peer profil", "Profil odpovídá uloženému IP plánu a uloženému uživatelskému jménu.")
        except (CredentialsError, OSError, ValueError) as exc:
            add("FAIL", "PPP peer profil", str(exc))
    else:
        add("FAIL", "PPP peer profil", "Nelze ověřit profil, protože PPPoE přihlašovací údaje nejsou připravené.")

    return checks


def format_report(checks: list[Check]) -> str:
    lines = ["Kontrola PPPoE připravenosti (pouze čtení)", ""]
    for check in checks:
        lines.append(f"[{check.status}] {check.label}: {check.detail}")
    failed = sum(check.status == "FAIL" for check in checks)
    warned = sum(check.status == "WARN" for check in checks)
    lines.extend(["", f"Výsledek: {failed} chyb, {warned} upozornění."])
    lines.append("Nebyl spuštěn pppd a nebyla změněna síť, routování, DNS ani firewall.")
    return "\n".join(lines)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("plan", help="cesta k uloženému IPv4/IPv6 návrhu")
    args = parser.parse_args()
    checks = run_preflight(args.plan)
    print(format_report(checks))
    return 1 if any(check.status == "FAIL" for check in checks) else 0


if __name__ == "__main__":
    raise SystemExit(main())
