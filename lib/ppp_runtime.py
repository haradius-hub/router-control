#!/usr/bin/env python3
"""Safely manage only the PPPoE pppd instance started by router-control."""
from __future__ import annotations

import argparse
import fcntl
import json
import os
import re
import shutil
import signal
import stat
import subprocess
import sys
import time
from pathlib import Path
from typing import Callable

try:
    from .ppp_preflight import run_preflight
    from .ppp_secrets import CredentialsError
except ImportError:
    from ppp_preflight import run_preflight
    from ppp_secrets import CredentialsError

DEFAULT_STATE_DIR = Path("/var/lib/router-control/pppoe")
STATE_NAME = "instance.json"
LOCK_NAME = ".runtime.lock"
PEER_NAME = "router-control"


class RuntimeErrorSafe(ValueError):
    """A safe, user-displayable PPP runtime error."""


def _proc_identity(pid: int, proc_root: Path = Path("/proc")) -> tuple[int, list[str], str]:
    """Return Linux start ticks, argv and executable path for a live process."""
    base = proc_root / str(pid)
    try:
        raw = (base / "stat").read_text(encoding="ascii")
        # comm is parenthesized and may itself contain spaces or parentheses.
        tail = raw[raw.rfind(")") + 2:].split()
        start_ticks = int(tail[19])
        argv_raw = (base / "cmdline").read_bytes()
        argv = [part.decode("utf-8", "replace") for part in argv_raw.split(b"\0") if part]
        exe = os.readlink(base / "exe")
    except (OSError, ValueError, IndexError) as exc:
        raise RuntimeErrorSafe("Proces PPPoE již neběží nebo nelze bezpečně ověřit jeho identitu.") from exc
    return start_ticks, argv, exe


def _matches_managed_process(pid: int, state: dict, proc_root: Path) -> bool:
    try:
        ticks, argv, exe = _proc_identity(pid, proc_root)
    except RuntimeErrorSafe:
        return False
    expected_exe = state.get("executable")
    return (
        ticks == state.get("start_ticks")
        and exe == expected_exe
        and bool(argv)
        and any(arg == "call" for arg in argv)
        and any(arg == PEER_NAME for arg in argv)
    )


def _read_state(state_dir: Path, *, require_root: bool) -> dict | None:
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(state_dir / STATE_NAME, flags)
    except FileNotFoundError:
        return None
    except OSError as exc:
        raise RuntimeErrorSafe("Evidence PPPoE instance chybí nebo není bezpečná.") from exc
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or stat.S_IMODE(info.st_mode) != 0o600:
            raise RuntimeErrorSafe("Evidence PPPoE instance musí být běžný soubor s právy 600.")
        if require_root and info.st_uid != 0:
            raise RuntimeErrorSafe("Evidence PPPoE instance musí vlastnit root.")
        chunks = []
        while True:
            part = os.read(fd, 65536)
            if not part:
                break
            chunks.append(part)
        try:
            state = json.loads(b"".join(chunks).decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise RuntimeErrorSafe("Evidence PPPoE instance je poškozená.") from exc
        if not isinstance(state, dict) or state.get("schema") != 1:
            raise RuntimeErrorSafe("Evidence PPPoE instance má neznámou strukturu.")
        if type(state.get("pid")) is not int or state["pid"] <= 1:
            raise RuntimeErrorSafe("Evidence PPPoE instance obsahuje neplatný PID.")
        if type(state.get("start_ticks")) is not int or state["start_ticks"] <= 0:
            raise RuntimeErrorSafe("Evidence PPPoE instance obsahuje neplatnou identitu procesu.")
        if not isinstance(state.get("executable"), str) or not state["executable"].startswith("/"):
            raise RuntimeErrorSafe("Evidence PPPoE instance neobsahuje platnou cestu k programu.")
        return state
    finally:
        os.close(fd)


def _write_state(state_dir: Path, state: dict, *, require_root: bool) -> None:
    temp = state_dir / f".instance.{os.getpid()}.tmp"
    data = (json.dumps(state, sort_keys=True) + "\n").encode("utf-8")
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
    fd = -1
    try:
        fd = os.open(temp, flags, 0o600)
        os.fchmod(fd, 0o600)
        if require_root:
            os.fchown(fd, 0, 0)
        view = memoryview(data)
        while view:
            written = os.write(fd, view)
            if written <= 0:
                raise RuntimeErrorSafe("Nepodařilo se zapsat evidenci PPPoE instance.")
            view = view[written:]
        os.fsync(fd)
        os.close(fd)
        fd = -1
        os.replace(temp, state_dir / STATE_NAME)
        dir_fd = os.open(state_dir, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
        try:
            os.fsync(dir_fd)
        finally:
            os.close(dir_fd)
    except OSError as exc:
        raise RuntimeErrorSafe("Bezpečné uložení evidence PPPoE instance selhalo.") from exc
    finally:
        if fd >= 0:
            os.close(fd)
        try:
            temp.unlink()
        except FileNotFoundError:
            pass


def _secure_state_dir(path: Path, *, require_root: bool) -> None:
    if not path.is_absolute() or ".." in path.parts:
        raise RuntimeErrorSafe("Cesta pro stav PPPoE musí být absolutní a bez '..'.")
    try:
        path.mkdir(mode=0o700, parents=True, exist_ok=True)
        info = path.lstat()
    except OSError as exc:
        raise RuntimeErrorSafe("Adresář stavu PPPoE nelze bezpečně připravit.") from exc
    if stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode):
        raise RuntimeErrorSafe("Adresář stavu PPPoE není bezpečný adresář.")
    if require_root and (info.st_uid != 0 or info.st_mode & 0o077):
        raise RuntimeErrorSafe("Adresář stavu PPPoE musí vlastnit root a mít práva nejvýše 700.")


def _locked(state_dir: Path, *, require_root: bool):
    _secure_state_dir(state_dir, require_root=require_root)
    flags = os.O_RDWR | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(state_dir / LOCK_NAME, flags, 0o600)
    except OSError as exc:
        raise RuntimeErrorSafe("Nelze bezpečně uzamknout správu PPPoE instance.") from exc
    info = os.fstat(fd)
    if not stat.S_ISREG(info.st_mode) or (require_root and info.st_uid != 0):
        os.close(fd)
        raise RuntimeErrorSafe("Zámek PPPoE instance není bezpečný.")
    os.fchmod(fd, 0o600)
    fcntl.flock(fd, fcntl.LOCK_EX)
    return fd



def _inspect_ppp_link(state_dir: Path, state: dict, *, sysfs_root: Path = Path("/sys")) -> str:
    """Inspect only fresh pppd log output belonging to this managed process."""
    offset = state.get("log_offset")
    if type(offset) is not int or offset < 0:
        return "Stav PPP linky nelze určit: evidence neobsahuje počáteční pozici logu."
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    try:
        fd = os.open(state_dir / "pppd.log", flags)
    except OSError:
        return "Stav PPP linky nelze určit: aktuální log není bezpečně dostupný."
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or stat.S_IMODE(info.st_mode) != 0o600:
            return "Stav PPP linky nelze určit: log nemá očekávaný bezpečný formát."
        if info.st_size < offset or info.st_size - offset > 1024 * 1024:
            return "Stav PPP linky nelze určit: log byl zkrácen nebo je neobvykle velký."
        os.lseek(fd, offset, os.SEEK_SET)
        data = bytearray()
        while len(data) <= 1024 * 1024:
            part = os.read(fd, min(65536, 1024 * 1024 + 1 - len(data)))
            if not part:
                break
            data.extend(part)
        fresh = data.decode("utf-8", "replace")
    finally:
        os.close(fd)
    interfaces = set(re.findall(r"Using interface (ppp[0-9]+)", fresh))
    interfaces.update(re.findall(r"Connect: (ppp[0-9]+) <--> ", fresh))
    if len(interfaces) != 1:
        if not interfaces:
            return "pppd zatím v novém logu nepotvrdil vytvoření PPP rozhraní."
        return "Stav PPP linky je nejednoznačný: log obsahuje více PPP rozhraní."
    iface = next(iter(interfaces))
    if re.search(r"(?:Connection terminated|Terminating on signal|Exit)", fresh):
        return f"pppd zaznamenal ukončení PPP spojení; rozhraní {iface} se nepovažuje za aktivní."
    iface_path = sysfs_root / "class" / "net" / iface
    try:
        if not iface_path.is_dir():
            return f"pppd vytvořil rozhraní {iface}, ale rozhraní nyní v systému není."
        flags_value = int((iface_path / "flags").read_text(encoding="ascii").strip(), 0)
    except (OSError, ValueError):
        return f"Rozhraní {iface} existuje, ale jeho stav nelze bezpečně ověřit."
    if not flags_value & 0x1:
        return f"PPP rozhraní {iface} existuje, ale není ve stavu UP."
    negotiated = bool(re.search(r"local\s+(?:IP|LL) address\s+[^\s]+", fresh))
    if negotiated:
        return f"PPP rozhraní {iface} je UP a čerstvý log potvrzuje vyjednání IP/IPv6 adresy."
    return f"PPP rozhraní {iface} je UP, ale čerstvý log zatím nepotvrzuje dokončené vyjednání IP/IPv6 adresy."

def inspect_instance(
    *, state_dir: str | Path = DEFAULT_STATE_DIR,
    proc_root: str | Path = "/proc",
    sysfs_root: str | Path = "/sys",
    require_root: bool = True,
) -> str:
    directory = Path(state_dir)
    # Status is strictly read-only: it does not create a state directory or lock.
    state = _read_state(directory, require_root=require_root)
    if state is None:
        return "PPPoE není spuštěno prostřednictvím router-control."
    if _matches_managed_process(state["pid"], state, Path(proc_root)):
        link_status = _inspect_ppp_link(directory, state, sysfs_root=Path(sysfs_root))
        return f"Proces pppd spravovaný router-control běží (PID {state['pid']}). {link_status}"
    return (
        "Evidence PPPoE instance existuje, ale proces již nelze ověřit. "
        "Z bezpečnostních důvodů nebude automaticky ukončen ani převzat. "
        "Před ručním zásahem zkontrolujte procesy pppd."
    )



def _open_secure_log(path: Path, *, require_root: bool) -> int:
    """Open the PPP log without following links and enforce private ownership/mode."""
    flags = (
        os.O_WRONLY | os.O_APPEND | os.O_CREAT
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_NONBLOCK", 0)
    )
    try:
        fd = os.open(path, flags, 0o600)
    except OSError as exc:
        raise RuntimeErrorSafe("Log PPPoE nelze bezpečně otevřít; symlink nebo nepřístupný soubor je odmítnut.") from exc
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            raise RuntimeErrorSafe("Log PPPoE musí být běžný soubor; speciální soubor byl odmítnut.")
        if require_root and info.st_uid != 0:
            raise RuntimeErrorSafe("Existující log PPPoE musí vlastnit root; vlastník nebyl automaticky změněn.")
        os.fchmod(fd, 0o600)
        return fd
    except Exception:
        os.close(fd)
        raise


def cleanup_stale_instance(
    *,
    state_dir: str | Path = DEFAULT_STATE_DIR,
    proc_root: str | Path = "/proc",
    require_root: bool = True,
    confirm: bool = False,
) -> str:
    """Remove only stale evidence when its PID no longer exists."""
    if not confirm:
        raise RuntimeErrorSafe("Vyčištění staré evidence vyžaduje výslovné potvrzení.")
    if require_root and os.geteuid() != 0:
        raise RuntimeErrorSafe("Vyčištění evidence PPPoE vyžaduje oprávnění root.")
    directory = Path(state_dir)
    lock_fd = _locked(directory, require_root=require_root)
    try:
        state = _read_state(directory, require_root=require_root)
        if state is None:
            return "Evidence PPPoE instance neexistuje; není co čistit."
        process_dir = Path(proc_root) / str(state["pid"])
        # A present PID directory may represent the original process, PID reuse,
        # or an unreadable process. Never infer staleness from identity mismatch.
        if os.path.lexists(process_dir):
            if _matches_managed_process(state["pid"], state, Path(proc_root)):
                raise RuntimeErrorSafe("Evidovaný PPPoE proces stále běží; evidence nebyla odstraněna.")
            raise RuntimeErrorSafe(
                "PID je obsazen jiným nebo neověřitelným procesem. "
                "Z bezpečnostních důvodů evidence nebyla odstraněna."
            )
        state_path = directory / STATE_NAME
        try:
            state_path.unlink()
        except OSError as exc:
            raise RuntimeErrorSafe("Starou evidenci PPPoE se nepodařilo bezpečně odstranit.") from exc
        return f"Stará evidence PPPoE instance (PID {state['pid']}) byla odstraněna; žádný proces nebyl ukončen."
    finally:
        os.close(lock_fd)


def connect(
    plan_path: str | Path,
    *,
    state_dir: str | Path = DEFAULT_STATE_DIR,
    proc_root: str | Path = "/proc",
    pppd_path: str | Path | None = None,
    preflight: Callable | None = None,
    popen: Callable = subprocess.Popen,
    require_root: bool = True,
    startup_wait: float = 0.25,
) -> str:
    if require_root and os.geteuid() != 0:
        raise RuntimeErrorSafe("Spuštění PPPoE vyžaduje oprávnění root.")
    directory = Path(state_dir)
    lock_fd = _locked(directory, require_root=require_root)
    process = None
    log_fd = None
    try:
        previous = _read_state(directory, require_root=require_root)
        if previous is not None:
            if _matches_managed_process(previous["pid"], previous, Path(proc_root)):
                raise RuntimeErrorSafe(f"Spravované PPPoE spojení již běží (PID {previous['pid']}).")
            raise RuntimeErrorSafe(
                "Existuje neověřitelná evidence předchozí PPPoE instance. "
                "Připojení zablokováno; nejprve ručně ověřte stav procesu."
            )

        checks = (preflight or run_preflight)(plan_path)
        blockers = [item for item in checks if item.status != "PASS"]
        if blockers:
            raise RuntimeErrorSafe(
                "Kontrola PPPoE obsahuje chyby nebo upozornění; připojení je zablokováno: "
                + "; ".join(f"{item.status} {item.label}: {item.detail}" for item in blockers)
            )

        executable = str(pppd_path) if pppd_path is not None else shutil.which("pppd")
        if not executable or not Path(executable).is_file() or not os.access(executable, os.X_OK):
            raise RuntimeErrorSafe("Spustitelný program pppd nebyl nalezen.")
        executable = str(Path(executable).resolve())
        log_path = directory / "pppd.log"
        log_fd = _open_secure_log(log_path, require_root=require_root)
        log_offset = os.fstat(log_fd).st_size
        process = popen(
            [executable, "nodetach", "call", PEER_NAME],
            stdin=subprocess.DEVNULL,
            stdout=log_fd,
            stderr=log_fd,
            close_fds=True,
            start_new_session=True,
        )
        time.sleep(max(0.0, startup_wait))
        if process.poll() is not None:
            raise RuntimeErrorSafe(
                f"pppd skončil bez navázání spravované instance (návratový kód {process.returncode}). "
                "Podrobnosti jsou v root-only logu pppd.log."
            )
        ticks, argv, actual_exe = _proc_identity(process.pid, Path(proc_root))
        if actual_exe != executable or "call" not in argv or PEER_NAME not in argv:
            raise RuntimeErrorSafe("Nově spuštěný proces pppd neodpovídá očekávanému peer profilu.")
        state = {
            "schema": 1,
            "pid": process.pid,
            "start_ticks": ticks,
            "executable": actual_exe,
            "peer": PEER_NAME,
            "log_offset": log_offset,
        }
        _write_state(directory, state, require_root=require_root)
        return f"Byla spuštěna PPPoE instance router-control (PID {process.pid})."
    except Exception:
        if process is not None and process.poll() is None:
            process.terminate()
            try:
                process.wait(timeout=3)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait(timeout=3)
        raise
    finally:
        if log_fd is not None:
            os.close(log_fd)
        os.close(lock_fd)


def disconnect(
    *,
    state_dir: str | Path = DEFAULT_STATE_DIR,
    proc_root: str | Path = "/proc",
    require_root: bool = True,
    pidfd_open: Callable = getattr(os, "pidfd_open", None),
    pidfd_signal: Callable = getattr(signal, "pidfd_send_signal", None),
    wait_seconds: float = 5.0,
) -> str:
    if require_root and os.geteuid() != 0:
        raise RuntimeErrorSafe("Odpojení PPPoE vyžaduje oprávnění root.")
    if pidfd_open is None or pidfd_signal is None:
        raise RuntimeErrorSafe("Systém nepodporuje bezpečné řízení procesu přes pidfd; odpojení bylo zablokováno.")
    directory = Path(state_dir)
    lock_fd = _locked(directory, require_root=require_root)
    pidfd = None
    try:
        state = _read_state(directory, require_root=require_root)
        if state is None:
            return "Router-control neeviduje žádné PPPoE spojení."
        pid = state["pid"]
        if not _matches_managed_process(pid, state, Path(proc_root)):
            raise RuntimeErrorSafe(
                "Proces neodpovídá evidované PPPoE instanci. Nebyl ukončen a evidence nebyla smazána."
            )
        try:
            pidfd = pidfd_open(pid, 0)
        except OSError as exc:
            raise RuntimeErrorSafe("Proces PPPoE nelze bezpečně otevřít přes pidfd; nebyl ukončen.") from exc
        # Re-check after obtaining pidfd to close the PID-reuse race.
        if not _matches_managed_process(pid, state, Path(proc_root)):
            raise RuntimeErrorSafe("Identita PPPoE procesu se změnila; odpojení bylo zablokováno.")
        try:
            pidfd_signal(pidfd, signal.SIGTERM, None, 0)
        except OSError as exc:
            raise RuntimeErrorSafe("Spravovanému procesu PPPoE se nepodařilo poslat SIGTERM.") from exc
        deadline = time.monotonic() + max(0.0, wait_seconds)
        while time.monotonic() < deadline:
            if not _matches_managed_process(pid, state, Path(proc_root)):
                break
            time.sleep(0.1)
        if _matches_managed_process(pid, state, Path(proc_root)):
            raise RuntimeErrorSafe(
                "pppd po SIGTERM stále běží. Nebyl poslán SIGKILL; evidence zůstává zachována."
            )
        (directory / STATE_NAME).unlink()
        return f"Spravovaná PPPoE instance (PID {pid}) byla odpojena."
    finally:
        if pidfd is not None:
            os.close(pidfd)
        os.close(lock_fd)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=("status", "connect", "disconnect", "cleanup-stale"))
    parser.add_argument("plan", nargs="?", help="cesta k uloženému IP plánu (povinná pro connect)")
    parser.add_argument("--confirm", action="store_true", help="výslovné potvrzení změny běžící sítě")
    args = parser.parse_args()
    if args.command == "connect" and not args.plan:
        parser.error("connect vyžaduje cestu k IP plánu")
    if args.command in {"connect", "disconnect", "cleanup-stale"} and not args.confirm:
        print("Změna běžící sítě vyžaduje výslovné potvrzení --confirm.", file=sys.stderr)
        return 2
    try:
        if args.command == "status":
            print(inspect_instance())
        elif args.command == "connect":
            print(connect(args.plan))
            print("Pozor: PPPoE profil může změnit výchozí trasu a DNS (defaultroute/usepeerdns).")
        elif args.command == "disconnect":
            print(disconnect())
            print("Odpojení nemusí obnovit předchozí výchozí trasu ani DNS.")
        else:
            print(cleanup_stale_instance(confirm=args.confirm))
        return 0
    except (RuntimeErrorSafe, CredentialsError, OSError, ValueError) as exc:
        print(f"PPPoE runtime: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
