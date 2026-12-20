#!/usr/bin/env bash
set -u

detect_net_backend() {
    if systemctl is-active --quiet systemd-networkd 2>/dev/null; then
        echo "systemd-networkd"
    elif systemctl is-active --quiet networking 2>/dev/null; then
        echo "ifupdown (networking)"
    else
        echo "ruční / jiný"
    fi
}

show_status() {
    local UPTIME MEM DISK ROOT_DEV TEMP STATUS_TEXT svc
    UPTIME=$(uptime -p 2>/dev/null || uptime)
    MEM=$(free -h | awk '/^Mem:/ {print $3 " / " $2}')
    DISK=$(df -h / | awk 'NR==2 {print $3 " / " $2 " (" $5 ")"}')
    ROOT_DEV=$(detect_physical_disk 2>/dev/null || echo "neznámý")
    TEMP=$(sensors 2>/dev/null | grep -E 'temp1|Package id|Tctl|edge' | head -n 2 | awk '{$1=$1;print}' | paste -sd '; ' -)
    [[ -z "$TEMP" ]] && TEMP="Nainstalujte lm-sensors"

    STATUS_TEXT="Provozní doba:   $UPTIME\n"
    STATUS_TEXT+="Paměť RAM:       $MEM\n"
    STATUS_TEXT+="Kořenový disk:   $ROOT_DEV ($DISK)\n"
    STATUS_TEXT+="Správce sítě:    $(detect_net_backend)\n"
    STATUS_TEXT+="Teploty:         $TEMP\n\n"
    STATUS_TEXT+="Klíčové služby:\n"

    for svc in systemd-networkd networking nftables dnsmasq crowdsec caddy headscale tailscaled; do
        if systemctl list-unit-files 2>/dev/null | grep -qE "^[[:space:]]*${svc}\.service\b"; then
            if systemctl is-active --quiet "$svc"; then
                STATUS_TEXT+="  [OK]   $svc\n"
            else
                STATUS_TEXT+="  [STOP] $svc\n"
            fi
        fi
    done

    whiptail --title "$TITLE - Přehled" --scrolltext --msgbox "$STATUS_TEXT" 22 76
}
