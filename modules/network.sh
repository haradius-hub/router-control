#!/usr/bin/env bash
set -u

NETWORKD_DIR="${NETWORKD_DIR:-/etc/systemd/network}"
IFUPDOWN_MAIN="${IFUPDOWN_MAIN:-/etc/network/interfaces}"
IFUPDOWN_DIR="${IFUPDOWN_DIR:-/etc/network/interfaces.d}"

has_systemd_networkd_config() {
    local files=()
    shopt -s nullglob
    files=("$NETWORKD_DIR"/*.network)
    shopt -u nullglob

    [[ ${#files[@]} -gt 0 ]] || return 1

    local f
    for f in "${files[@]}"; do
        [[ -s "$f" ]] && return 0
    done
    return 1
}

has_ifupdown_config() {
    if [[ -s "$IFUPDOWN_MAIN" ]] && grep -qE '^[[:space:]]*(iface|source|source-directory)\\b' "$IFUPDOWN_MAIN" 2>/dev/null; then
        return 0
    fi

    local files=()
    shopt -s nullglob
    files=("$IFUPDOWN_DIR"/*)
    shopt -u nullglob

    local f
    for f in "${files[@]}"; do
        [[ -f "$f" && -s "$f" ]] && return 0
    done
    return 1
}

unit_exists() {
    local unit="$1"
    systemctl list-unit-files 2>/dev/null | grep -qE "^[[:space:]]*${unit}\\b"
}

# Read-only inventory of physical NICs. No interface configuration is changed.
show_physical_interfaces() {
    local path iface mac state carrier speed duplex driver out=""
    local count=0

    for path in /sys/class/net/*; do
        [[ -e "$path/device" ]] || continue
        iface="${path##*/}"
        mac=$(cat "$path/address" 2>/dev/null || echo "neznámá")
        state=$(cat "$path/operstate" 2>/dev/null || echo "unknown")
        carrier=$(cat "$path/carrier" 2>/dev/null || echo "unknown")
        speed=$(cat "$path/speed" 2>/dev/null || echo "unknown")
        duplex=$(cat "$path/duplex" 2>/dev/null || echo "unknown")
        driver="neznámý"
        if [[ -L "$path/device/driver" ]]; then
            driver=$(basename "$(readlink -f "$path/device/driver")")
        fi

        case "$carrier" in
            1) carrier="připojeno" ;;
            0) carrier="odpojeno" ;;
            *) carrier="neznámý" ;;
        esac
        [[ "$speed" =~ ^[0-9]+$ && "$speed" -gt 0 ]] || speed="neznámá"
        [[ "$duplex" == "full" || "$duplex" == "half" ]] || duplex="neznámý"

        out+="Rozhraní: $iface\n"
        out+="  MAC:       $mac\n"
        out+="  Stav:      $state / $carrier\n"
        out+="  Rychlost:  ${speed} Mbit/s\n"
        out+="  Duplex:    $duplex\n"
        out+="  Ovladač:   $driver\n\n"
        ((count+=1))
    done

    if (( count == 0 )); then
        out="Nebyly nalezeny žádné fyzické síťové karty.\nVirtuální rozhraní (bridge, veth, tunel apod.) se záměrně nezobrazují."
    else
        out="Fyzické síťové karty (pouze čtení):\n\n$out"
        out+="\nPočet nalezených karet: $count"
    fi

    whiptail --title "$TITLE - Fyzické síťové porty" --scrolltext --msgbox "$out" 24 82
}

show_vlans() {
    local VLANS
    VLANS=$(ip -d link show type vlan 2>/dev/null | awk '
        /^[0-9]+:/ {
            iface=$2
            gsub(/:/, "", iface)
            split(iface, a, "@")
            iface=a[1]
            parent=a[2]
        }
        /vlan id / {
            id=""
            for (i=1; i<=NF; i++) if ($i=="id") id=$(i+1)
            printf "%-18s VLAN %-4s (parent: %s)\\n", iface, id, (parent ? parent : "?")
        }')
    [[ -z "$VLANS" ]] && VLANS="Žádná aktivní 802.1Q VLAN rozhraní nebyla nalezena."
    whiptail --title "$TITLE - VLAN rozhraní" --scrolltext --msgbox "$VLANS" 18 76
}

show_vpn() {
    local OUT="" WG_INFO TS_INFO IF_INFO
    IF_INFO=$(ip -br -c=never addr show | grep -E '^(wg|tailscale|ts[0-9]|tun|tap)[0-9a-zA-Z_-]*' || true)
    [[ -n "$IF_INFO" ]] && OUT+="Rozhraní:\\n$IF_INFO\\n\\n"

    if command -v wg >/dev/null 2>&1; then
        WG_INFO=$(wg show 2>&1 || true)
        [[ -n "$WG_INFO" ]] && OUT+="WireGuard:\\n$WG_INFO\\n\\n"
    fi

    if command -v tailscale >/dev/null 2>&1; then
        TS_INFO=$(tailscale status 2>&1 || true)
        [[ -n "$TS_INFO" ]] && OUT+="Tailscale:\\n$TS_INFO\\n"
    fi

    [[ -z "$OUT" ]] && OUT="Žádná aktivní VPN rozhraní ani nástroje (wg/tailscale) nebyly nalezeny."
    whiptail --title "$TITLE - VPN / Tunely" --scrolltext --msgbox "$OUT" 22 82
}

net_backend_menu() {
    local CURRENT HAS_NETD HAS_IFUP CFG_NETD CFG_IFUP CHOICE ERR_FILE
    ERR_FILE="$TMP_DIR/net_backend.err"

    CURRENT=$(detect_net_backend 2>/dev/null || echo "neznámý")
    HAS_NETD=$(unit_exists "systemd-networkd.service" && echo "ano" || echo "ne")
    HAS_IFUP=$(unit_exists "networking.service" && echo "ano" || echo "ne")

    CFG_NETD=$(has_systemd_networkd_config && echo "OK" || echo "CHYBÍ")
    CFG_IFUP=$(has_ifupdown_config && echo "OK" || echo "CHYBÍ")

    CHOICE=$(whiptail --title "$TITLE - Správce sítě" --menu \\
        "Aktivní: $CURRENT\\nnetworkd: unit=$HAS_NETD, conf=$CFG_NETD | ifupdown: unit=$HAS_IFUP, conf=$CFG_IFUP\\n(Změna se neaplikuje hned, SSH zůstává nedotčeno.)" \\
        20 78 6 \\
        "1" "Ověřit a povolit systemd-networkd (vyžaduje *.network)" \\
        "2" "Ověřit a povolit ifupdown / networking (vyžaduje interfaces)" \\
        "3" "Zálohovat konfigurace před změnou" \\
        "4" "Zakázat neaktivního správce sítě (bezpečnostní krok 2)" \\
        "5" "Zobrazit fyzické síťové porty (MAC, link, rychlost)" \\
        "6" "Zpět" 3>&1 1>&2 2>&3) || return

    case "$CHOICE" in
        1)
            if [[ "$HAS_NETD" != "ano" ]]; then
                whiptail --msgbox "systemd-networkd není nainstalován." 8 48
                return
            fi
            if ! has_systemd_networkd_config; then
                whiptail --title "Chybí konfigurace" --msgbox \\
                    "V $NETWORKD_DIR nebyl nalezen žádný neprázdný soubor *.network.\\nPovolení systemd-networkd bylo zablokováno." 10 66
                return
            fi

            whiptail --defaultno --yesno \\
                "Konfigurace $NETWORKD_DIR/*.network nalezena.\\nPovolit systemd-networkd při startu?\\n\\nStávající běžící síť nebude automaticky vypnuta." \\
                12 64 || return

            : >"$ERR_FILE"
            if systemctl enable systemd-networkd >"$ERR_FILE" 2>&1; then
                whiptail --msgbox "systemd-networkd povolen.\\nOvěřte rozhraní a restart proveďte z konzole." 10 62
            else
                show_cmd_error "Chyba systemd-networkd" "$ERR_FILE" "Nepodařilo se povolit systemd-networkd."
            fi
            ;;
        2)
            if [[ "$HAS_IFUP" != "ano" ]]; then
                whiptail --msgbox "ifupdown (networking.service) není nainstalován." 8 54
                return
            fi
            if ! has_ifupdown_config; then
                whiptail --title "Chybí konfigurace" --msgbox \\
                    "Nebyla nalezena platná konfigurace v $IFUPDOWN_MAIN ani $IFUPDOWN_DIR.\\nPovolení networking bylo zablokováno." 10 68
                return
            fi

            whiptail --defaultno --yesno \\
                "Konfigurace ifupdown nalezena.\\nPovolit networking při startu?\\n\\nStávající běžící síť nebude automaticky vypnuta." \\
                12 64 || return

            : >"$ERR_FILE"
            if systemctl enable networking >"$ERR_FILE" 2>&1; then
                whiptail --msgbox "networking povolen.\\nOvěřte rozhraní a restart proveďte z konzole." 10 62
            else
                show_cmd_error "Chyba networking" "$ERR_FILE" "Nepodařilo se povolit networking."
            fi
            ;;
        3) backup_configs ;;
        4)
            local TO_DISABLE=""
            if systemctl is-active --quiet systemd-networkd 2>/dev/null && \\
               systemctl is-enabled --quiet networking 2>/dev/null && \\
               has_systemd_networkd_config; then
                TO_DISABLE="networking"
            elif systemctl is-active --quiet networking 2>/dev/null && \\
                 systemctl is-enabled --quiet systemd-networkd 2>/dev/null && \\
                 has_ifupdown_config; then
                TO_DISABLE="systemd-networkd"
            fi

            if [[ -z "$TO_DISABLE" ]]; then
                whiptail --msgbox \\
                    "Není co bezpečně zakázat (chybí aktivní správce, ověřená konfigurace nebo záložní jednotka)." \\
                    10 68
                return
            fi

            whiptail --defaultno --yesno \\
                "Zakázat neaktivní službu '$TO_DISABLE' při startu?\\nAktivní správce zůstane beze změny." 10 62 || return

            : >"$ERR_FILE"
            if systemctl disable "$TO_DISABLE" >"$ERR_FILE" 2>&1; then
                whiptail --msgbox "Služba $TO_DISABLE byla zakázána." 8 48
            else
                show_cmd_error "Chyba disable" "$ERR_FILE" "Nepodařilo se zakázat $TO_DISABLE."
            fi
            ;;
        5) show_physical_interfaces ;;
        6) return ;;
    esac
}
