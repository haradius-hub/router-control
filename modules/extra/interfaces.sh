#!/usr/bin/env bash
set -u

show_interfaces_detail() {
    local out="" iface ethtool_info

    out+="Rozhraní a statistiky:\n"
    out+="$(ip -s link show 2>&1)"

    if command -v ethtool >/dev/null 2>&1; then
        out+="\n\nLink / Speed (ethtool):\n"
        for iface in /sys/class/net/*; do
            iface=${iface##*/}
            [[ "$iface" == "lo" ]] && continue
            ethtool_info=$(ethtool "$iface" 2>/dev/null | awk -F': ' '/Link detected:|Speed:|Duplex:/ {printf "  %-14s %s\n", $1, $2}')
            if [[ -n "$ethtool_info" ]]; then
                out+="$iface:\n$ethtool_info"
            fi
        done
    else
        out+="\n\nTip: pro rychlost/duplex nainstalujte ethtool."
    fi

    whiptail --title "${TITLE:-Router Control} - Porty a link" --scrolltext --msgbox "$out" 24 84
}

MENU_ENTRIES+=("interfaces|Porty a link (HP 331T / ethtool)|show_interfaces_detail")
