#!/usr/bin/env python3
"""Secure storage for PPPoE credentials used by Debian pppd.

Credentials are written to a root-only indirect-secret file. The standard
pap-secrets and chap-secrets files receive only a username and a reference to
that file. This module does not start pppd or alter network configuration.
"""
from __future__ import annotations

import argparse
import curses
import fcntl
import os
import secrets
import shlex
import stat
import sys
from pathlib import Path

PPPD_DIR = Path("/etc/ppp")
SECRET_DIR_NAME = "router-control"
SECRET_FILE_NAME = "pppoe.secret"
PAP_FILE_NAME = "pap-secrets"
CHAP_FILE_NAME = "chap-secrets"
BEGIN_MARKER = "# BEGIN router-control managed PPPoE"
END_MARKER = "# END router-control managed PPPoE"
MAX_USERNAME_LENGTH = 256
MAX_PASSWORD_BYTES = 400


class CredentialsError(ValueError):
    """Safe, user-displayable credential storage error."""


class UserCancelled(Exception):
    """Interactive credential entry was cancelled."""


def _validate_text(value: str, label: str, *, max_bytes: int) -> None:
    if not isinstance(value, str) or not value:
        raise CredentialsError(f"{label} nesmí být prázdné.")
    try:
        encoded = value.encode("utf-8")
    except UnicodeEncodeError as exc:
        raise CredentialsError(f"{label} obsahuje nepodporovaný znak.") from exc
    if len(encoded) > max_bytes:
        raise CredentialsError(f"{label} je příliš dlouhé.")
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in value):
        raise CredentialsError(f"{label} nesmí obsahovat řídicí znaky ani nový řádek.")


def validate_credentials(username: str, password: str) -> None:
    _validate_text(username, "Uživatelské jméno", max_bytes=MAX_USERNAME_LENGTH)
    _validate_text(password, "Heslo", max_bytes=MAX_PASSWORD_BYTES)
    if any(ch.isspace() for ch in username):
        raise CredentialsError("Uživatelské jméno PPPoE nesmí obsahovat mezery.")
    if username in {"*", "-"}:
        raise CredentialsError("Toto uživatelské jméno není pro PPPoE povoleno.")


def _pppd_quote(value: str) -> str:
    """Quote one pppd secrets-file word; escape parser metacharacters."""
    return '"' + value.replace("\\", "\\\\").replace('"', '\\"') + '"'


def _check_directory(path: Path, *, require_root: bool) -> int:
    try:
        info = path.lstat()
    except FileNotFoundError as exc:
        raise CredentialsError("Adresář PPP konfigurace neexistuje.") from exc
    if stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode):
        raise CredentialsError("Adresář PPP konfigurace není bezpečný běžný adresář.")
    if require_root and (info.st_uid != 0 or info.st_mode & 0o022):
        raise CredentialsError("Adresář PPP konfigurace musí vlastnit root a nesmí být zapisovatelný skupinou ani ostatními.")
    flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)
    try:
        return os.open(path, flags)
    except OSError as exc:
        raise CredentialsError("Nelze bezpečně otevřít adresář PPP konfigurace.") from exc


def _read_regular_at(dir_fd: int, name: str, *, require_root: bool) -> bytes:
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(name, flags, dir_fd=dir_fd)
    except FileNotFoundError:
        return b""
    except OSError as exc:
        raise CredentialsError(f"Nelze bezpečně otevřít soubor {name}.") from exc
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            raise CredentialsError(f"Soubor {name} není běžný soubor.")
        if require_root and info.st_uid != 0:
            raise CredentialsError(f"Soubor {name} musí vlastnit root.")
        chunks: list[bytes] = []
        while True:
            chunk = os.read(fd, 65536)
            if not chunk:
                break
            chunks.append(chunk)
        return b"".join(chunks)
    finally:
        os.close(fd)


def _atomic_write_at(dir_fd: int, name: str, data: bytes, *, require_root: bool) -> None:
    temp_name = f".{name}.{secrets.token_hex(8)}.tmp"
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
    fd = -1
    try:
        fd = os.open(temp_name, flags, 0o600, dir_fd=dir_fd)
        os.fchmod(fd, 0o600)
        if require_root:
            os.fchown(fd, 0, 0)
        view = memoryview(data)
        while view:
            written = os.write(fd, view)
            view = view[written:]
        os.fsync(fd)
        os.close(fd)
        fd = -1
        os.replace(temp_name, name, src_dir_fd=dir_fd, dst_dir_fd=dir_fd)
        os.fsync(dir_fd)
    except OSError as exc:
        raise CredentialsError(f"Bezpečné uložení souboru {name} se nezdařilo.") from exc
    finally:
        if fd >= 0:
            os.close(fd)
        try:
            os.unlink(temp_name, dir_fd=dir_fd)
        except FileNotFoundError:
            pass


def _replace_managed_block(original: bytes, username: str, secret_reference: str) -> bytes:
    try:
        text = original.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise CredentialsError("Existující PPP secrets soubor není platný UTF-8 text; nebyl změněn.") from exc

    lines = text.splitlines()
    begin_positions = [i for i, line in enumerate(lines) if line == BEGIN_MARKER]
    end_positions = [i for i, line in enumerate(lines) if line == END_MARKER]
    if len(begin_positions) != len(end_positions) or len(begin_positions) > 1:
        raise CredentialsError("V PPP secrets souboru je poškozený spravovaný blok; soubor nebyl změněn.")
    if begin_positions:
        start, end = begin_positions[0], end_positions[0]
        if end <= start:
            raise CredentialsError("V PPP secrets souboru je chybné pořadí spravovaného bloku.")
        del lines[start:end + 1]

    if any(line.rstrip().endswith("\\") for line in lines):
        raise CredentialsError("PPP secrets soubor používá pokračování řádků; bezpečná úprava byla odmítnuta.")

    # Do not silently create a second entry for an account managed by an
    # administrator outside this application's marked block.
    for line in lines:
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        try:
            words = shlex.split(line, comments=True, posix=True)
        except ValueError as exc:
            raise CredentialsError("Existující PPP secrets soubor obsahuje nečitelný řádek; nebyl změněn.") from exc
        if words and words[0] == username:
            raise CredentialsError("Toto PPPoE uživatelské jméno už existuje mimo spravovaný blok. Nejprve ověřte ruční konfiguraci v PPP secrets souboru.")

    block = [
        BEGIN_MARKER,
        f"{_pppd_quote(username)} * {_pppd_quote(secret_reference)}",
        END_MARKER,
    ]
    while lines and not lines[-1].strip():
        lines.pop()
    if lines:
        lines.extend(["", *block])
    else:
        lines = block
    return ("\n".join(lines) + "\n").encode("utf-8")


def _extract_managed_username(data: bytes, expected_reference: str) -> str:
    try:
        lines = data.decode("utf-8").splitlines()
    except UnicodeDecodeError as exc:
        raise CredentialsError("PPP secrets soubor není platný UTF-8 text.") from exc
    starts = [i for i, line in enumerate(lines) if line == BEGIN_MARKER]
    ends = [i for i, line in enumerate(lines) if line == END_MARKER]
    if len(starts) != 1 or len(ends) != 1 or ends[0] <= starts[0]:
        raise CredentialsError("Spravovaný PPPoE záznam nebyl nalezen nebo je poškozený.")
    entries = [line for line in lines[starts[0] + 1:ends[0]] if line.strip()]
    if len(entries) != 1:
        raise CredentialsError("Spravovaný PPPoE záznam má neplatnou strukturu.")
    try:
        words = shlex.split(entries[0], comments=True, posix=True)
    except ValueError as exc:
        raise CredentialsError("Spravovaný PPPoE záznam nelze bezpečně přečíst.") from exc
    if len(words) != 3 or words[1] != "*" or words[2] != expected_reference:
        raise CredentialsError("PAP/CHAP záznam neodkazuje na očekávané PPPoE tajemství.")
    validate_credentials(words[0], "validation-only")
    return words[0]


def load_saved_username(*, ppp_dir: str | Path = PPPD_DIR, require_root: bool = True) -> str:
    """Return the configured PPPoE username after verifying both auth references."""
    directory = Path(ppp_dir)
    if not directory.is_absolute() or ".." in directory.parts:
        raise CredentialsError("Cesta k PPP konfiguraci musí být absolutní a nesmí obsahovat '..'.")
    if require_root and os.geteuid() != 0:
        raise CredentialsError("Čtení PPPoE údajů vyžaduje oprávnění root.")
    ppp_dir_fd = _check_directory(directory, require_root=require_root)
    secret_dir_fd = -1
    try:
        secret_dir_fd = os.open(
            SECRET_DIR_NAME,
            os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0),
            dir_fd=ppp_dir_fd,
        )
        secret_dir_info = os.fstat(secret_dir_fd)
        if not stat.S_ISDIR(secret_dir_info.st_mode) or secret_dir_info.st_mode & 0o077:
            raise CredentialsError("Adresář PPPoE tajemství nemá bezpečná oprávnění.")
        if require_root and secret_dir_info.st_uid != 0:
            raise CredentialsError("Adresář PPPoE tajemství musí vlastnit root.")
        secret_content = _read_private_at(secret_dir_fd, SECRET_FILE_NAME, require_root=require_root)
        try:
            secret_words = shlex.split(secret_content.decode("utf-8"), comments=False, posix=True)
        except (UnicodeDecodeError, ValueError) as exc:
            raise CredentialsError("Soubor PPPoE tajemství má neplatný formát.") from exc
        if len(secret_words) != 1 or not secret_words[0]:
            raise CredentialsError("Soubor PPPoE tajemství je prázdný nebo má neplatný formát.")

        secret_reference = "@" + str(directory / SECRET_DIR_NAME / SECRET_FILE_NAME)
        pap_username = _extract_managed_username(
            _read_private_at(ppp_dir_fd, PAP_FILE_NAME, require_root=require_root),
            secret_reference,
        )
        chap_username = _extract_managed_username(
            _read_private_at(ppp_dir_fd, CHAP_FILE_NAME, require_root=require_root),
            secret_reference,
        )
        if pap_username != chap_username:
            raise CredentialsError("Uživatelská jména v PAP a CHAP souboru se neshodují.")
        return pap_username
    except OSError as exc:
        raise CredentialsError("Uložené PPPoE tajemství nebylo nalezeno nebo není bezpečné.") from exc
    finally:
        if secret_dir_fd >= 0:
            os.close(secret_dir_fd)
        os.close(ppp_dir_fd)


def _read_private_at(dir_fd: int, name: str, *, require_root: bool) -> bytes:
    try:
        fd = os.open(name, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0), dir_fd=dir_fd)
    except OSError as exc:
        raise CredentialsError(f"Soubor {name} chybí nebo není bezpečný.") from exc
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_mode & 0o077:
            raise CredentialsError(f"Soubor {name} musí být běžný soubor s právy 600.")
        if require_root and info.st_uid != 0:
            raise CredentialsError(f"Soubor {name} musí vlastnit root.")
        chunks: list[bytes] = []
        while True:
            chunk = os.read(fd, 65536)
            if not chunk:
                break
            chunks.append(chunk)
        return b"".join(chunks)
    finally:
        os.close(fd)


def _ensure_secret_directory(ppp_dir_fd: int, *, require_root: bool) -> int:
    try:
        os.mkdir(SECRET_DIR_NAME, 0o700, dir_fd=ppp_dir_fd)
    except FileExistsError:
        pass
    except OSError as exc:
        raise CredentialsError("Nelze vytvořit zabezpečený adresář pro PPPoE heslo.") from exc

    flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)
    try:
        secret_dir_fd = os.open(SECRET_DIR_NAME, flags, dir_fd=ppp_dir_fd)
    except OSError as exc:
        raise CredentialsError("Adresář pro PPPoE heslo není bezpečný.") from exc
    info = os.fstat(secret_dir_fd)
    if not stat.S_ISDIR(info.st_mode) or (require_root and info.st_uid != 0):
        os.close(secret_dir_fd)
        raise CredentialsError("Adresář pro PPPoE heslo musí být běžný adresář vlastněný rootem.")
    os.fchmod(secret_dir_fd, 0o700)
    return secret_dir_fd


def _regular_file_exists_at(dir_fd: int, name: str, *, require_root: bool) -> bool:
    try:
        info = os.stat(name, dir_fd=dir_fd, follow_symlinks=False)
    except FileNotFoundError:
        return False
    if stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode):
        raise CredentialsError(f"Soubor {name} není bezpečný běžný soubor.")
    if require_root and info.st_uid != 0:
        raise CredentialsError(f"Soubor {name} musí vlastnit root.")
    return True


def _restore_at(dir_fd: int, name: str, original: bytes | None, existed: bool,
                *, require_root: bool) -> None:
    if existed:
        _atomic_write_at(dir_fd, name, original or b"", require_root=require_root)
    else:
        try:
            os.unlink(name, dir_fd=dir_fd)
            os.fsync(dir_fd)
        except FileNotFoundError:
            pass


def store_credentials(
    username: str,
    password: str,
    *,
    ppp_dir: str | Path = PPPD_DIR,
    require_root: bool = True,
) -> None:
    """Store PPPoE credentials without exposing the password in argv or logs."""
    validate_credentials(username, password)
    directory = Path(ppp_dir)
    if not directory.is_absolute() or ".." in directory.parts:
        raise CredentialsError("Cesta k PPP konfiguraci musí být absolutní a nesmí obsahovat '..'.")
    if require_root and os.geteuid() != 0:
        raise CredentialsError("Uložení PPPoE údajů vyžaduje oprávnění root.")

    ppp_dir_fd = _check_directory(directory, require_root=require_root)
    secret_dir_fd = -1
    lock_fd = -1
    try:
        lock_flags = os.O_RDWR | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0)
        try:
            lock_fd = os.open(".router-control-ppp-secrets.lock", lock_flags, 0o600, dir_fd=ppp_dir_fd)
        except OSError as exc:
            raise CredentialsError("Nelze bezpečně uzamknout PPP secrets soubory.") from exc
        lock_info = os.fstat(lock_fd)
        if not stat.S_ISREG(lock_info.st_mode) or (require_root and lock_info.st_uid != 0):
            raise CredentialsError("Zámek PPP secrets není bezpečný běžný soubor.")
        os.fchmod(lock_fd, 0o600)
        fcntl.flock(lock_fd, fcntl.LOCK_EX)

        secret_dir_fd = _ensure_secret_directory(ppp_dir_fd, require_root=require_root)
        secret_path = str(directory / SECRET_DIR_NAME / SECRET_FILE_NAME)

        pap_exists = _regular_file_exists_at(ppp_dir_fd, PAP_FILE_NAME, require_root=require_root)
        chap_exists = _regular_file_exists_at(ppp_dir_fd, CHAP_FILE_NAME, require_root=require_root)
        secret_exists = _regular_file_exists_at(secret_dir_fd, SECRET_FILE_NAME, require_root=require_root)
        pap_original = _read_regular_at(ppp_dir_fd, PAP_FILE_NAME, require_root=require_root)
        chap_original = _read_regular_at(ppp_dir_fd, CHAP_FILE_NAME, require_root=require_root)
        secret_original = (
            _read_private_at(secret_dir_fd, SECRET_FILE_NAME, require_root=require_root)
            if secret_exists else None
        )
        pap_updated = _replace_managed_block(pap_original, username, "@" + secret_path)
        chap_updated = _replace_managed_block(chap_original, username, "@" + secret_path)
        secret_content = (_pppd_quote(password) + "\n").encode("utf-8")

        # Prepare both auth-file contents before writing. If any atomic replacement
        # fails, restore all three previous files (or remove newly created ones).
        try:
            _atomic_write_at(ppp_dir_fd, PAP_FILE_NAME, pap_updated, require_root=require_root)
            _atomic_write_at(ppp_dir_fd, CHAP_FILE_NAME, chap_updated, require_root=require_root)
            _atomic_write_at(secret_dir_fd, SECRET_FILE_NAME, secret_content, require_root=require_root)
        except (OSError, CredentialsError) as exc:
            rollback_errors = []
            for dir_fd, name, original, existed in (
                (ppp_dir_fd, PAP_FILE_NAME, pap_original, pap_exists),
                (ppp_dir_fd, CHAP_FILE_NAME, chap_original, chap_exists),
                (secret_dir_fd, SECRET_FILE_NAME, secret_original, secret_exists),
            ):
                try:
                    _restore_at(dir_fd, name, original, existed, require_root=require_root)
                except (OSError, CredentialsError):
                    rollback_errors.append(name)
            if rollback_errors:
                raise CredentialsError(
                    "Uložení PPPoE údajů selhalo a automatický návrat nebyl úplný. "
                    "Zkontrolujte soubory pap-secrets, chap-secrets a router-control/pppoe.secret."
                ) from exc
            raise CredentialsError("Uložení PPPoE údajů selhalo; původní konfigurace byla obnovena.") from exc
    finally:
        if secret_dir_fd >= 0:
            os.close(secret_dir_fd)
        if lock_fd >= 0:
            os.close(lock_fd)
        os.close(ppp_dir_fd)


def _draw_form(stdscr, username: str, password: str, confirmation: str,
               active: int, reveal: bool, message: str) -> None:
    stdscr.erase()
    height, width = stdscr.getmaxyx()
    if height < 14 or width < 80:
        raise CredentialsError("Terminál je příliš malý. Zvětšete jej alespoň na 80 × 14 znaků.")

    stdscr.addstr(0, 2, "Router Control – PPPoE přihlašovací údaje")
    stdscr.addstr(2, 2, "Údaje přesně podle poskytovatele internetu.")
    stdscr.addstr(3, 2, "Heslo je skryté; F2 jej dočasně zobrazí nebo znovu skryje.")
    labels = ["Jméno od poskytovatele", "Heslo od poskytovatele", "Potvrzení hesla"]
    values = [username, password, confirmation]
    for index, (label, value) in enumerate(zip(labels, values)):
        y = 4 + index * 2
        stdscr.addstr(y, 2, label + ":")
        shown = value if index == 0 or reveal else ("*" * len(value))
        available = max(1, width - 25)
        shown = shown[-available:]
        if index == active:
            stdscr.addstr(y + 1, 4, "> " + shown)
        else:
            stdscr.addstr(y + 1, 4, "  " + shown)
    stdscr.addstr(11, 2, "Zobrazení hesla: " + ("ZAPNUTO" if reveal else "VYPNUTO"))
    if message:
        stdscr.addstr(12, 2, message[: max(1, width - 4)])
    stdscr.addstr(height - 1, 2, "Tab/šipky: pole | F2: zobrazit/skrýt | Enter: pokračovat/uložit | Esc: zrušit")
    stdscr.refresh()


def _interactive_values() -> tuple[str, str]:
    def form(stdscr):
        curses.noecho()
        curses.cbreak()
        stdscr.keypad(True)
        try:
            curses.curs_set(0)
        except curses.error:
            pass
        values = ["", "", ""]
        active = 0
        reveal = False
        message = ""
        while True:
            _draw_form(stdscr, values[0], values[1], values[2], active, reveal, message)
            key = stdscr.get_wch()
            message = ""
            if key == "\x1b":
                raise UserCancelled
            if key == curses.KEY_F(2):
                reveal = not reveal
                continue
            if key in ("\t", curses.KEY_DOWN):
                active = (active + 1) % 3
                continue
            if key == curses.KEY_UP:
                active = (active - 1) % 3
                continue
            if key in ("\n", "\r", curses.KEY_ENTER):
                if active < 2:
                    active += 1
                    continue
                try:
                    validate_credentials(values[0], values[1])
                except CredentialsError as exc:
                    message = str(exc)
                    active = 0 if not values[0] else 1
                    continue
                if values[1] != values[2]:
                    message = "Hesla se neshodují. Zkontrolujte obě pole."
                    active = 1
                    continue
                result = (values[0], values[1])
                values[1] = ""
                values[2] = ""
                return result
            if key in (curses.KEY_BACKSPACE, "\b", "\x7f"):
                if values[active]:
                    values[active] = values[active][:-1]
                continue
            if isinstance(key, str) and key.isprintable() and len(values[active].encode("utf-8")) < (
                MAX_USERNAME_LENGTH if active == 0 else MAX_PASSWORD_BYTES
            ):
                if active == 0 and key.isspace():
                    message = "Uživatelské jméno nesmí obsahovat mezery."
                else:
                    values[active] += key

    return curses.wrapper(form)


def configure_from_terminal(plan_path: str | Path) -> int:
    if os.geteuid() != 0:
        print("Uložení PPPoE údajů vyžaduje spuštění router-menu přes sudo.", file=sys.stderr)
        return 1
    try:
        from network_config import load_plan
    except ImportError:
        from .network_config import load_plan

    try:
        plan = load_plan(plan_path)
        if plan["wan"]["ipv4_mode"] != "pppoe":
            print("Uložený WAN návrh není v režimu PPPoE. Nejprve upravte IP návrh.", file=sys.stderr)
            return 1
        username, password = _interactive_values()
        store_credentials(username, password)
        password = ""
        username = ""
        print("PPPoE přihlašovací údaje byly bezpečně uloženy. Síť nebyla změněna.")
        return 0
    except (UserCancelled, KeyboardInterrupt):
        print("Zadávání PPPoE údajů bylo zrušeno; nic nebylo změněno.")
        return 130
    except (CredentialsError, OSError, ValueError, curses.error) as exc:
        print(f"PPPoE údaje nebyly uloženy: {exc}", file=sys.stderr)
        return 1


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    configure = sub.add_parser("configure", help="interaktivně uloží PPPoE údaje")
    configure.add_argument("plan", help="cesta k ověřenému WAN/LAN návrhu")
    args = parser.parse_args()
    if args.command == "configure":
        return configure_from_terminal(args.plan)
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
