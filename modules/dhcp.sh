#!/usr/bin/env bash
set -u

show_leases() {
    local leases="${DHCP_LEASES_FILE:-/var/lib/misc/dnsmasq.leases}"
    local out="" dup_ip dup_mac failed_neigh

    if [[ -f "$leases" ]]; then
        out+="Pronájmy (IP | MAC | Host):\n"
        out+=$(awk '{print $3 "  |  " $2 "  |  " $4}' "$leases")
        [[ -z "$out" ]] && out="Žádné aktivní DHCP pronájmy."
        out+="\n\nKontrola konfliktů:\n"
        dup_ip=$(awk '{print $3}' "$leases" | sort | uniq -d | paste -sd ', ' - || true)
        dup_mac=$(awk '{print $2}' "$leases" | sort | uniq -d | paste -sd ', ' - || true)
        out+="• Duplicitní IP:  ${dup_ip:-žádné}\n"
        out+="• Duplicitní MAC: ${dup_mac:-žádné}\n"
    else
        out="Soubor $leases nebyl nalezen.\n"
    fi

    failed_neigh=$(ip neigh show | awk '$NF=="FAILED" {print $1 " (" $3 ")"}' | paste -sd ', ' - || true)
    out+="• ARP FAILED:     ${failed_neigh:-žádné}\n"

    whiptail --title "$TITLE - DHCP a konflikty" --scrolltext --msgbox "$out" 22 78
}

dhcp_menu() {
    local err_file="$TMP_DIR/dhcp.err"
    local dnsmasq_conf="${DNSMASQ_CONF:-/etc/dnsmasq.conf}"

    while true; do
        local choice
        choice=$(whiptail --title "$TITLE - DHCP / DNS" --menu "Vyberte akci:" 15 66 4 \
            "1" "Zobrazit pronájmy a konflikty" \
            "2" "Upravit konfiguraci ($dnsmasq_conf)" \
            "3" "Restartovat dnsmasq" \
            "4" "Zpět" 3>&1 1>&2 2>&3) || break

        case "$choice" in
            1) show_leases ;;
            2) open_editor "$dnsmasq_conf" ;;
            3)
                : >"$err_file"
                if systemctl restart dnsmasq >"$err_file" 2>&1; then
                    whiptail --msgbox "dnsmasq restartován." 8 42
                else
                    show_cmd_error "Chyba dnsmasq" "$err_file" \
                        "systemctl restart dnsmasq selhal (zkontrolujte 'journalctl -u dnsmasq')."
                fi
                ;;
            4) break ;;
        esac
    done
}
