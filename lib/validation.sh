#!/usr/bin/env bash
set -u

collect_targets() {
    local out=()
    local path
    for path in "${CONFIG_TARGETS[@]}"; do
        [[ -e "$path" ]] && out+=("$path")
    done
    [[ ${#out[@]} -gt 0 ]] && printf '%s\n' "${out[@]}"
}

detect_physical_disk() {
    local root_src name type
    root_src=$(findmnt -no SOURCE / 2>/dev/null || true)
    [[ -z "$root_src" ]] && return 1

    while read -r name type; do
        if [[ "$type" == "disk" && -e "/dev/$name" ]]; then
            printf '/dev/%s\n' "$name"
            return 0
        fi
    done < <(lsblk -srno NAME,TYPE "$root_src" 2>/dev/null || true)

    return 1
}

archive_is_safe() {
    local archive="$1"
    command -v python3 >/dev/null 2>&1 || return 1
    python3 - "$archive" <<'PY'
import posixpath, sys, tarfile
try:
    with tarfile.open(sys.argv[1], "r:gz") as tf:
        members=tf.getmembers()
        if not members: raise ValueError("empty")
        seen=set()
        for m in members:
            name=m.name
            clean=name.rstrip("/")
            parts=clean.split("/")
            if (not clean or name.startswith("/") or
                any(p in ("", ".", "..") for p in parts) or
                posixpath.normpath(clean)!=clean or
                (clean!="etc" and not clean.startswith("etc/")) or
                clean in seen or not (m.isfile() or m.isdir())):
                raise ValueError("unsafe archive member")
            seen.add(clean)
except Exception:
    sys.exit(1)
sys.exit(0)
PY
}

show_cmd_error() {
    local box_title="$1"
    local err_file="$2"
    local fallback="$3"
    local err_text=""

    [[ -f "$err_file" ]] && err_text=$(<"$err_file")
    [[ -z "$err_text" ]] && err_text="$fallback"

    whiptail --title "$box_title" --scrolltext --msgbox "$err_text" 15 74
}

open_editor() {
    local target="$1"
    if [[ ! -e "$target" ]]; then
        whiptail --defaultno --yesno \
            "Soubor $target neexistuje.\nVytvořit nový prázdný?" 10 62 || return
    fi

    if command -v nano >/dev/null 2>&1; then
        nano "$target"
    elif [[ -n "${EDITOR:-}" ]] && command -v "$EDITOR" >/dev/null 2>&1; then
        "$EDITOR" "$target"
    else
        whiptail --title "Chybí editor" --msgbox \
            "Editor 'nano' není nainstalován.\nNainstalujte: apt install nano" 9 54
    fi
}
