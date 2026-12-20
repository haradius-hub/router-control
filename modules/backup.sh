#!/usr/bin/env bash
set -u

write_archive_checksum() {
    local archive="$1" base
    base=$(basename "$archive")
    (cd "$(dirname "$archive")" && sha256sum -- "$base" > "$base.sha256")
}
prune_archives() {
    local pattern="$1" keep="$2" list=() old
    mapfile -t list < <(ls -1t "$BACKUP_DIR"/$pattern 2>/dev/null || true)
    if [[ ${#list[@]} -gt "$keep" ]]; then
        for old in "${list[@]:$keep}"; do rm -f -- "$old" "$old.sha256"; done
    fi
}

backup_configs() {
    local STAMP ARCHIVE SIZE SHA ERR_FILE
    local TARGETS=() REL_TARGETS=()
    ERR_FILE="$TMP_DIR/backup.err"
    : >"$ERR_FILE"

    mapfile -t TARGETS < <(collect_targets)
    if [[ ${#TARGETS[@]} -eq 0 ]]; then
        whiptail --title "$TITLE - Záloha" --msgbox "Nebyly nalezeny žádné cíle k záloze." 8 56
        return
    fi

    REL_TARGETS=("${TARGETS[@]#/}")
    mkdir -p "$BACKUP_DIR"
    chmod 700 "$BACKUP_DIR"
    STAMP=$(date +"%Y%m%d-%H%M%S")
    ARCHIVE="$BACKUP_DIR/router-config-$STAMP.tar.gz"

    if tar -czf "$ARCHIVE" -C / "${REL_TARGETS[@]}" 2>"$ERR_FILE" && archive_is_safe "$ARCHIVE" && write_archive_checksum "$ARCHIVE"; then
        chmod 600 "$ARCHIVE"
        chmod 600 "$ARCHIVE.sha256"
        prune_archives "router-config-*.tar.gz" "${KEEP_BACKUPS:-20}"
        SIZE=$(du -h "$ARCHIVE" | awk '{print $1}')
        SHA=$(sha256sum "$ARCHIVE" | awk '{print $1}')
        whiptail --title "$TITLE - Záloha hotová" --msgbox \
            "Archiv vytvořen a ověřen:\n$ARCHIVE\nVelikost: $SIZE\nSHA-256:  ${SHA:0:24}..." 12 72
    else
        show_cmd_error "Chyba zálohy" "$ERR_FILE" "Vytvoření nebo kontrola archivu selhalo."
    fi
}

restore_backup() {
    local FILES=() MENU_ITEMS=() OLD_LIST=()
    local idx file name size CHOICE SELECTED SELECTED_NAME ACTION
    local PRE_ARCHIVE TARGETS=() REL_TARGETS=() ERR_FILE

    ERR_FILE="$TMP_DIR/restore.err"

    while true; do
        FILES=()
        MENU_ITEMS=()
        idx=1

        shopt -s nullglob
        OLD_LIST=("$BACKUP_DIR"/router-config-*.tar.gz "$BACKUP_DIR"/pre-restore-*.tar.gz)
        shopt -u nullglob

        if [[ ${#OLD_LIST[@]} -eq 0 ]]; then
            whiptail --title "$TITLE - Zálohy" --msgbox "V $BACKUP_DIR nejsou žádné zálohy." 8 54
            return
        fi

        mapfile -t FILES < <(ls -1t "${OLD_LIST[@]}" 2>/dev/null || true)
        for file in "${FILES[@]}"; do
            name=$(basename "$file")
            size=$(du -h "$file" | awk '{print $1}')
            MENU_ITEMS+=("$idx" "$name ($size)")
            ((idx++))
        done

        CHOICE=$(whiptail --title "$TITLE - Správa záloh" \
            --menu "Vyberte archiv (ESC / Cancel = zpět):" 20 78 10 \
            "${MENU_ITEMS[@]}" 3>&1 1>&2 2>&3) || return

        SELECTED="${FILES[$((CHOICE - 1))]}"
        SELECTED_NAME=$(basename "$SELECTED")

        ACTION=$(whiptail --title "$TITLE - Akce se zálohou" \
            --menu "Archiv: $SELECTED_NAME" 15 70 4 \
            "1" "Obnovit konfiguraci z archivu" \
            "2" "Zobrazit obsah archivu" \
            "3" "Smazat vybraný archiv" \
            "4" "Zpět" 3>&1 1>&2 2>&3) || continue

        case "$ACTION" in
            1)
                if ! archive_is_safe "$SELECTED"; then
                    whiptail --title "Nebezpečný nebo poškozený archiv" --msgbox \
                        "Archiv neprošel kontrolou obsahu/cest:\n$SELECTED_NAME" 10 66
                    continue
                fi

                if [[ -f "$SELECTED.sha256" ]]; then
                    if ! (cd "$(dirname "$SELECTED")" && sha256sum -c "$(basename "$SELECTED").sha256") >/dev/null 2>&1; then
                        whiptail --title "Chybný kontrolní součet" --msgbox \
                            "SHA-256 kontrola archivu $SELECTED_NAME selhala. Obnova byla zablokována." 10 70
                        continue
                    fi
                else
                    whiptail --defaultno --yesno \
                        "Archiv nemá soubor SHA-256 (pravděpodobně starší záloha). Přesto pokračovat?" 10 68 || continue
                fi

                whiptail --defaultno --yesno \
                    "Obnovit $SELECTED_NAME do /?\n\nZměny v síti aplikujte ručně (kvůli SSH)." \
                    12 64 || continue

                TARGETS=()
                mapfile -t TARGETS < <(collect_targets)
                PRE_ARCHIVE="$BACKUP_DIR/pre-restore-$(date +"%Y%m%d-%H%M%S").tar.gz"
                if [[ ${#TARGETS[@]} -gt 0 ]]; then
                    REL_TARGETS=("${TARGETS[@]#/}")
                    if tar -czf "$PRE_ARCHIVE" -C / "${REL_TARGETS[@]}" 2>/dev/null && archive_is_safe "$PRE_ARCHIVE" && write_archive_checksum "$PRE_ARCHIVE"; then
                        chmod 600 "$PRE_ARCHIVE"
                        chmod 600 "$PRE_ARCHIVE.sha256"
                        prune_archives "pre-restore-*.tar.gz" "${KEEP_PRE_RESTORE:-5}"
                    else
                        PRE_ARCHIVE=""
                    fi
                else
                    PRE_ARCHIVE=""
                fi

                : >"$ERR_FILE"
                if tar --no-same-owner --no-same-permissions -xzf "$SELECTED" -C / 2>"$ERR_FILE"; then
                    whiptail --title "Obnova hotová" --msgbox \
                        "Obnova dokončena.\nZáchrana: ${PRE_ARCHIVE:-nevznikla}" 10 60
                    return
                else
                    show_cmd_error "Chyba obnovy" "$ERR_FILE" "Rozbalení selhalo."
                fi
                ;;
            2)
                whiptail --title "Obsah: $SELECTED_NAME" --scrolltext --msgbox \
                    "$(tar -tzf "$SELECTED" 2>&1 || true)" 20 78
                ;;
            3)
                whiptail --defaultno --yesno "Smazat archiv $SELECTED_NAME?" 9 58 || continue
                if [[ "$SELECTED" == "$BACKUP_DIR"/router-config-*.tar.gz || "$SELECTED" == "$BACKUP_DIR"/pre-restore-*.tar.gz ]]; then
                    rm -f -- "$SELECTED"
                fi
                ;;
            4) continue ;;
        esac
    done
}
