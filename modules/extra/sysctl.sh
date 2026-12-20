#!/usr/bin/env bash
set -u

show_sysctl_router() {
    local out="" keys=(
        net.ipv4.ip_forward
        net.ipv6.conf.all.forwarding
        net.ipv4.conf.all.rp_filter
        net.ipv4.conf.default.rp_filter
        net.netfilter.nf_conntrack_count
        net.netfilter.nf_conntrack_max
    )
    local k val

    out+="Klíčové parametry jádra:\n"
    for k in "${keys[@]}"; do
        val=$(sysctl -n "$k" 2>/dev/null || echo "n/a")
        out+=$(printf "  %-36s %s\n" "$k" "$val")
        out+="\n"
    done

    if [[ -d /etc/sysctl.d ]]; then
        out+="\nSoubory v /etc/sysctl.d:\n"
        out+="$(ls -la /etc/sysctl.d 2>&1)"
    fi

    whiptail --title "${TITLE:-Router Control} - sysctl" --scrolltext --msgbox "$out" 22 82
}

MENU_ENTRIES+=("sysctl|Parametry jádra (sysctl / conntrack)|show_sysctl_router")
