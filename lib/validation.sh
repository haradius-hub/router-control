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
    local listing mode path

    listing=$(tar -tvzf "$archive" 2>/dev/null) || return 1
    [[ -z "$listing" ]] && return 1

    while IFS= read -r line; do
        mode=${line%% *}
        path=${line##* }

        case "$mode" in
            -*|d*) ;;
            *) return 1 ;;
        esac

        if [[ "$path" == /* || "$path" == *..* ]]; then
            return 1
        fi

        if [[ "$path" != "etc" && "$path" != "etc/"* && "$path" != "./etc" && "$path" != "./etc/"* ]]; then
            return 1
        fi
    done <<<"$listing"

    return 0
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
