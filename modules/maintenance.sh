#!/usr/bin/env bash
set -u

update_packages() {
    local rc=1
    clear
    if ! apt update; then
        read -rp "apt update selhal. Stiskněte Enter pro návrat do menu..."
        return
    fi

    if whiptail --defaultno --yesno \
        "Seznam balíčků je aktualizován.\n\nChcete nyní spustit interaktivní 'apt upgrade'?\n(Změny si předem potvrdíte v terminálu.)" \
        11 62; then
        clear
        apt upgrade
        rc=$?
        if [[ $rc -eq 0 ]]; then
            read -rp "Aktualizace dokončena. Stiskněte Enter pro návrat do menu..."
        else
            read -rp "apt upgrade skončil s kódem $rc (přerušeno nebo chyba). Stiskněte Enter..."
        fi
    else
        whiptail --msgbox "Aktualizace seznamu balíčků hotova. 'apt upgrade' můžete spustit později ručně." 10 62
    fi
}

power_menu() {
    local pwr
    pwr=$(whiptail --title "$TITLE - Napájení" --menu "Zvolte akci:" 12 50 3 \
        "1" "Restartovat router" \
        "2" "Vypnout router" \
        "3" "Zpět" 3>&1 1>&2 2>&3) || return

    case "$pwr" in
        1) whiptail --defaultno --yesno "Opravdu restartovat router?" 8 44 && reboot ;;
        2) whiptail --defaultno --yesno "Opravdu vypnout router?" 8 44 && poweroff ;;
    esac
}
