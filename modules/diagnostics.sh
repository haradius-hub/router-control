#!/usr/bin/env bash
set -u

diag_menu() {
    while true; do
        local D_CHOICE GW OUT SSD_DEV

        D_CHOICE=$(whiptail --title "$TITLE - Diagnostika" --menu "Vyberte test:" 17 68 6 \
            "1" "Směrovací tabulka (ip route)" \
            "2" "ARP / sousedé (ip neigh)" \
            "3" "Test konektivity (brána + DNS)" \
            "4" "Logy služeb (journalctl -n 40)" \
            "5" "SMART stav systémového SSD" \
            "6" "Zpět" 3>&1 1>&2 2>&3) || break

        case "$D_CHOICE" in
            1) whiptail --title "Routes" --scrolltext --msgbox "$(ip route show 2>&1)" 20 78 ;;
            2) whiptail --title "ARP / Neigh" --scrolltext --msgbox "$(ip neigh show 2>&1)" 20 78 ;;
            3)
                GW=$(ip route show default 2>/dev/null | awk '{print $3; exit}')
                OUT="Výchozí brána: ${GW:-nenalezena}\n"
                if [[ -n "$GW" ]]; then
                    ping -c 2 -W 2 "$GW" >/dev/null 2>&1 && OUT+="Ping brána: OK\n" || OUT+="Ping brána: FAIL\n"
                fi
                getent hosts deb.debian.org >/dev/null 2>&1 && OUT+="DNS (deb.debian.org): OK\n" || OUT+="DNS (deb.debian.org): FAIL\n"
                whiptail --title "Test sítě" --msgbox "$OUT" 11 56
                ;;
            4)
                whiptail --title "Logy routeru" --scrolltext --msgbox \
                    "$(journalctl -u nftables -u dnsmasq -u caddy -u crowdsec -n 40 --no-pager 2>&1)" 22 84
                ;;
            5)
                if command -v smartctl >/dev/null 2>&1 && SSD_DEV=$(detect_physical_disk); then
                    whiptail --title "SMART $SSD_DEV" --scrolltext --msgbox \
                        "$(smartctl -A -H "$SSD_DEV" 2>&1)" 22 84
                else
                    whiptail --msgbox "Nainstalujte smartmontools nebo se nepodařilo určit disk." 8 60
                fi
                ;;
            6) break ;;
        esac
    done
}
