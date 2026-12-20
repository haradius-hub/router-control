#!/usr/bin/env bash
set -u

show_leases() {
    local leases="${DHCP_LEASES_FILE:-/var/lib/misc/dnsmasq.leases}"
    local out="" dup_ip dup_mac failed_neigh lease_rows=""

    if [[ -r "$leases" ]]; then
        lease_rows=$(awk 'NF >= 4 && $2 != "" && $3 != "" {
            printf "%-39s | %-17s | %s\n", $3, $2, ($4 == "*" ? "(bez hostname)" : $4)
        }' "$leases")
        if [[ -n "$lease_rows" ]]; then
            out="Pronájmy (IP | MAC | Host):\n$lease_rows"
            dup_ip=$(awk 'NF >= 4 {print $3}' "$leases" | sort | uniq -d | paste -sd ', ' - || true)
            dup_mac=$(awk 'NF >= 4 {print tolower($2)}' "$leases" | sort | uniq -d | paste -sd ', ' - || true)
            out+="\nKontrola konfliktů:\n"
            out+="• Duplicitní IP:  ${dup_ip:-žádné}\n"
            out+="• Duplicitní MAC: ${dup_mac:-žádné}\n"
        else
            out="Žádné platné DHCP pronájmy v souboru $leases."
        fi
    else
        out="Soubor $leases nebyl nalezen nebo není čitelný.\n"
    fi

    if command -v ip >/dev/null 2>&1; then
        failed_neigh=$(ip neigh show 2>/dev/null | awk '$NF=="FAILED" {print $1 " (rozhraní " $3 ")"}' | paste -sd ', ' - || true)
    else
        failed_neigh="příkaz ip není dostupný"
    fi
    out+="\nNeúspěšné ARP/NDP záznamy: ${failed_neigh:-žádné}\n"

    whiptail --title "$TITLE - DHCP a konflikty" --scrolltext --msgbox "$out" 22 82
}

# dnsmasq --test parses the selected configuration and included files.
# It does not start/restart the daemon or alter the active network.
validate_dnsmasq_config() {
    local config="${DNSMASQ_CONF:-/etc/dnsmasq.conf}"
    local err_file="$TMP_DIR/dnsmasq-test.err"
    local result

    if ! command -v dnsmasq >/dev/null 2>&1; then
        whiptail --title "$TITLE - Kontrola dnsmasq" --msgbox \
            "Příkaz dnsmasq není nainstalován. Konfiguraci nelze ověřit." 9 68
        return 1
    fi
    if [[ ! -f "$config" || ! -r "$config" ]]; then
        whiptail --title "$TITLE - Kontrola dnsmasq" --msgbox \
            "Konfigurační soubor neexistuje nebo není čitelný:\n$config" 9 72
        return 1
    fi

    : >"$err_file"
    if dnsmasq --test --conf-file="$config" >"$err_file" 2>&1; then
        result=$(<"$err_file")
        [[ -n "$result" ]] || result="dnsmasq oznámil, že konfigurace je platná."
        whiptail --title "$TITLE - Konfigurace je platná" --scrolltext --msgbox \
            "$result\n\nKontrolovaný soubor: $config\nSlužba nebyla restartována a aktivní síť se nezměnila." 14 76
        return 0
    fi

    result=$(<"$err_file")
    [[ -n "$result" ]] || result="dnsmasq --test skončil chybou bez podrobnějšího výstupu."
    whiptail --title "$TITLE - Chyba konfigurace" --scrolltext --msgbox \
        "$result\n\nKontrolovaný soubor: $config\nKonfigurace nebyla načtena do běžící služby." 16 76
    return 1
}

dhcp_menu() {
    local err_file="$TMP_DIR/dhcp.err"
    local dnsmasq_conf="${DNSMASQ_CONF:-/etc/dnsmasq.conf}"

    while true; do
        local choice
        choice=$(whiptail --title "$TITLE - DHCP / DNS" --menu "Vyberte akci:" 17 72 5 \
            "1" "Zobrazit pronájmy a konflikty" \
            "2" "Upravit konfiguraci ($dnsmasq_conf)" \
            "3" "Pouze ověřit konfiguraci dnsmasq" \
            "4" "Restartovat dnsmasq" \
            "5" "Zpět" 3>&1 1>&2 2>&3) || break

        case "$choice" in
            1) show_leases ;;
            2) open_editor "$dnsmasq_conf" ;;
            3) validate_dnsmasq_config ;;
            4)
                : >"$err_file"
                if systemctl restart dnsmasq >"$err_file" 2>&1; then
                    whiptail --msgbox "dnsmasq restartován." 8 42
                else
                    show_cmd_error "Chyba dnsmasq" "$err_file" \
                        "systemctl restart dnsmasq selhal (zkontrolujte 'journalctl -u dnsmasq')."
                fi
                ;;
            5) break ;;
        esac
    done
}
