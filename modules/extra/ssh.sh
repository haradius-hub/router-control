#!/usr/bin/env bash
set -u

show_ssh_audit() {
    local out=""

    out+="Aktivní SSH relace:\n"
    out+="$(ss -tnp 2>/dev/null | awk '$1=="ESTAB" && ($4 ~ /:22$/ || $5 ~ /:22$/)' || true)"
    [[ "$out" == *"ESTAB"* ]] || out+="Aktivní SSH relace: žádné nebo nedostupné\n"

    out+="\n\nPřihlášení uživatelé (who):\n"
    out+="$(who 2>&1 || true)"

    if command -v sshd >/dev/null 2>&1; then
        out+="\n\nEfektivní konfigurace (sshd -T, vybrané volby):\n"
        out+="$(sshd -T 2>&1 | grep -E '^(port|permitrootlogin|passwordauthentication|pubkeyauthentication|allowusers|maxauthtries)\b' || true)"
    fi

    if systemctl list-unit-files 2>/dev/null | grep -qE '^[[:space:]]*fail2ban\.service\b'; then
        out+="\n\nfail2ban: $(systemctl is-active fail2ban 2>/dev/null || echo unknown)"
    fi

    whiptail --title "${TITLE:-Router Control} - SSH a přístup" --scrolltext --msgbox "$out" 23 84
}

MENU_ENTRIES+=("ssh|SSH relace a bezpečnost (sshd -T)|show_ssh_audit")
