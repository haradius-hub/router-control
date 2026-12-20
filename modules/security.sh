#!/usr/bin/env bash
set -u

crowdsec_menu() {
    local ERR_FILE="$TMP_DIR/crowdsec.err"

    while true; do
        local CS_CHOICE
        CS_CHOICE=$(whiptail --title "$TITLE - CrowdSec" --menu "Vyberte akci:" 17 66 5 \
            "1" "Zablokované IP adresy (cscli decisions list)" \
            "2" "Poslední alerty (15 záznamů)" \
            "3" "Stav bouncerů (cscli bouncers list)" \
            "4" "Restartovat službu crowdsec" \
            "5" "Zpět do hlavního menu" 3>&1 1>&2 2>&3) || break

        case "$CS_CHOICE" in
            1)
                if command -v cscli >/dev/null 2>&1; then
                    whiptail --title "CrowdSec Decisions" --scrolltext --msgbox "$(cscli decisions list 2>&1)" 22 82
                else
                    whiptail --msgbox "CrowdSec (cscli) není nainstalován." 8 48
                fi
                ;;
            2)
                if command -v cscli >/dev/null 2>&1; then
                    whiptail --title "CrowdSec Alerty" --scrolltext --msgbox "$(cscli alerts list -l 15 2>&1)" 22 82
                else
                    whiptail --msgbox "CrowdSec (cscli) není nainstalován." 8 48
                fi
                ;;
            3)
                if command -v cscli >/dev/null 2>&1; then
                    whiptail --title "CrowdSec Bouncers" --scrolltext --msgbox "$(cscli bouncers list 2>&1)" 20 82
                else
                    whiptail --msgbox "CrowdSec (cscli) není nainstalován." 8 48
                fi
                ;;
            4)
                : >"$ERR_FILE"
                if systemctl restart crowdsec >"$ERR_FILE" 2>&1; then
                    whiptail --msgbox "CrowdSec restartován." 8 40
                else
                    show_cmd_error "Chyba CrowdSec" "$ERR_FILE" \
                        "Restart CrowdSec selhal (zkontrolujte 'journalctl -u crowdsec')."
                fi
                ;;
            5) break ;;
        esac
    done
}
