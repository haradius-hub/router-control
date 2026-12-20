#!/usr/bin/env bash
set -u

verify_backups_menu() {
    local backup_dir="${BACKUP_DIR:-/var/backups/router-config}"
    local out="" f sha_file status latest

    if [[ ! -d "$backup_dir" ]]; then
        whiptail --title "Kontrola záloh" --msgbox "Adresář $backup_dir neexistuje." 8 54
        return
    fi

    shopt -s nullglob
    local files=("$backup_dir"/*.tar.gz)
    shopt -u nullglob

    if [[ ${#files[@]} -eq 0 ]]; then
        whiptail --title "Kontrola záloh" --msgbox "V $backup_dir nejsou žádné .tar.gz archivy." 8 58
        return
    fi

    latest=$(ls -1t "${files[@]}" | head -n 1)
    out+="Nejnovější archiv: $(basename "$latest")\n\n"

    while IFS= read -r f; do
        sha_file="${f}.sha256"
        if [[ -f "$sha_file" ]]; then
            if (cd "$backup_dir" && sha256sum -c "$(basename "$sha_file")") >/dev/null 2>&1; then
                status="SHA-OK"
            else
                status="SHA-FAIL"
            fi
        else
            status="NO-SHA"
        fi
        out+=$(printf "  %-10s %s\n" "$status" "$(basename "$f")")
        out+="\n"
    done < <(ls -1t "${files[@]}")

    whiptail --title "${TITLE:-Router Control} - Integrita záloh" --scrolltext --msgbox "$out" 22 82
}

MENU_ENTRIES+=("backup_verify|Ověření SHA-256 záloh|verify_backups_menu")
