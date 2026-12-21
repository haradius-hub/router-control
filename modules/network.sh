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
    if [[ -s "$IFUPDOWN_MAIN" ]] && grep -qE '^[[:space:]]*(iface|source|source-directory)\b' "$IFUPDOWN_MAIN" 2>/dev/null; then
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
    systemctl list-unit-files 2>/dev/null | grep -qE "^[[:space:]]*${unit}\b"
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
            printf "%-18s VLAN %-4s (parent: %s)\n", iface, id, (parent ? parent : "?")
        }')
    [[ -z "$VLANS" ]] && VLANS="Žádná aktivní 802.1Q VLAN rozhraní nebyla nalezena."
    whiptail --title "$TITLE - VLAN rozhraní" --scrolltext --msgbox "$VLANS" 18 76
}

show_vpn() {
    local OUT="" WG_INFO TS_INFO IF_INFO
    IF_INFO=$(ip -br -c=never addr show | grep -E '^(wg|tailscale|ts[0-9]|tun|tap)[0-9a-zA-Z_-]*' || true)
    [[ -n "$IF_INFO" ]] && OUT+="Rozhraní:\n$IF_INFO\n\n"

    if command -v wg >/dev/null 2>&1; then
        WG_INFO=$(wg show 2>&1 || true)
        [[ -n "$WG_INFO" ]] && OUT+="WireGuard:\n$WG_INFO\n\n"
    fi

    if command -v tailscale >/dev/null 2>&1; then
        TS_INFO=$(tailscale status 2>&1 || true)
        [[ -n "$TS_INFO" ]] && OUT+="Tailscale:\n$TS_INFO\n"
    fi

    [[ -z "$OUT" ]] && OUT="Žádná aktivní VPN rozhraní ani nástroje (wg/tailscale) nebyly nalezeny."
    whiptail --title "$TITLE - VPN / Tunely" --scrolltext --msgbox "$OUT" 22 82
}

# Prepare a persistent WAN/LAN role draft. This deliberately does not alter
# kernel links, networkd, ifupdown, routes, firewall or DNS configuration.
network_plan_wizard() {
    local state_dir="${NETWORK_PLAN_DIR:-/var/lib/router-control}"
    local plan_file="$state_dir/network-plan.conf"
    local tmp_file iface mac info wan="" lan_output="" count=0
    local -a interfaces=() menu_args=() lan_ifaces=() lan_macs=()
    local path

    for path in /sys/class/net/*; do
        [[ -e "$path/device" ]] || continue
        iface="${path##*/}"
        [[ "$iface" =~ ^[A-Za-z0-9_.:-]{1,15}$ ]] || continue
        mac=$(cat "$path/address" 2>/dev/null || true)
        [[ "$mac" =~ ^([[:xdigit:]]{2}:){5}[[:xdigit:]]{2}$ ]] || continue
        interfaces+=("$iface")
        ((count+=1))
    done

    if (( count < 2 )); then
        whiptail --title "$TITLE - Prvotní konfigurace" --msgbox \
            "Pro návrh WAN/LAN je potřeba alespoň dvě fyzické síťové karty. Nalezeno: $count." 9 68
        return
    fi

    for iface in "${interfaces[@]}"; do
        info=$(ip -brief addr show dev "$iface" 2>/dev/null | tr '\n' ' ')
        menu_args+=("$iface" "MAC $(cat "/sys/class/net/$iface/address") | ${info:-bez IP adresy}")
    done

    wan=$(whiptail --title "$TITLE - Prvotní konfigurace" --menu \
        "Vyberte fyzický port, který bude sloužit jako WAN. Zatím se nic nemění." \
        20 86 10 "${menu_args[@]}" 3>&1 1>&2 2>&3) || return
    [[ -n "$wan" ]] || return

    local -a lan_args=()
    for iface in "${interfaces[@]}"; do
        [[ "$iface" == "$wan" ]] && continue
        lan_args+=("$iface" "MAC $(cat "/sys/class/net/$iface/address")" "ON")
    done

    lan_output=$(whiptail --title "$TITLE - Prvotní konfigurace" --separate-output --checklist \
        "Vyberte jeden nebo více portů LAN. WAN port '$wan' je vyřazen." \
        20 86 10 "${lan_args[@]}" 3>&1 1>&2 2>&3) || return

    [[ -n "$lan_output" ]] || {
        whiptail --msgbox "Musíte vybrat alespoň jeden LAN port." 8 52
        return
    }

    while IFS= read -r iface; do
        [[ -n "$iface" ]] || continue
        [[ " ${interfaces[*]} " == *" $iface "* && "$iface" != "$wan" ]] || {
            whiptail --msgbox "Výběr obsahuje neplatné rozhraní. Návrh nebyl uložen." 8 62
            return
        }
        lan_ifaces+=("$iface")
        mac=$(cat "/sys/class/net/$iface/address" 2>/dev/null || true)
        [[ "$mac" =~ ^([[:xdigit:]]{2}:){5}[[:xdigit:]]{2}$ ]] || return
        lan_macs+=("$mac")
    done <<< "$lan_output"

    (( ${#lan_ifaces[@]} > 0 )) || return
    mac=$(cat "/sys/class/net/$wan/address" 2>/dev/null || true)
    [[ "$mac" =~ ^([[:xdigit:]]{2}:){5}[[:xdigit:]]{2}$ ]] || return

    if [[ -e "$plan_file" ]]; then
        whiptail --defaultno --yesno \
            "Návrh již existuje: $plan_file\nPřepsat jej novým výběrem?" 10 68 || return
    fi

    if ! install -d -m 700 "$state_dir"; then
        whiptail --msgbox "Nelze vytvořit adresář $state_dir." 8 60
        return
    fi
    tmp_file=$(mktemp "$state_dir/.network-plan.XXXXXX") || return
    {
        printf '# Návrh rolí rozhraní vytvořený Router Control Center.\n'
        printf '# Pouze návrh: tento soubor nebyl aplikován do síťové konfigurace.\n'
        printf 'WAN_IFACE=%q\n' "$wan"
        printf 'WAN_MAC=%q\n' "$mac"
        printf 'LAN_IFACES=('
        printf ' %q' "${lan_ifaces[@]}"
        printf ' )\nLAN_MACS=('
        printf ' %q' "${lan_macs[@]}"
        printf ' )\n'
    } > "$tmp_file" && chmod 600 "$tmp_file" && mv -f -- "$tmp_file" "$plan_file"
    if [[ $? -eq 0 ]]; then
        whiptail --title "$TITLE - Návrh uložen" --msgbox \
            "Návrh WAN/LAN byl uložen do:\n$plan_file\n\nWAN: $wan\nLAN: ${lan_ifaces[*]}\n\nSíťová konfigurace nebyla změněna." 13 72
    else
        rm -f -- "$tmp_file"
        whiptail --msgbox "Návrh se nepodařilo bezpečně uložit." 8 56
    fi
}


# Validate a saved plan without sourcing or executing its contents.
network_plan_check() {
    local state_dir="${NETWORK_PLAN_DIR:-/var/lib/router-control}"
    local plan_file="$state_dir/network-plan.conf"
    local line wan="" wan_mac="" lan_raw="" mac_raw=""
    local current_mac iface item errors="" report=""
    local i j
    local -a lan_ifaces=() lan_macs=()

    if [[ ! -f "$plan_file" || -L "$plan_file" ]]; then
        whiptail --title "$TITLE - Kontrola návrhu" --msgbox \
            "Uložený návrh nebyl nalezen nebo není běžným souborem:\n$plan_file" 9 70
        return
    fi
    [[ "$(stat -c '%a' "$plan_file" 2>/dev/null)" == "600" ]] || errors+="Soubor nemá očekávaná přístupová práva 600.\n"

    while IFS= read -r line || [[ -n "$line" ]]; do
        [[ -z "$line" || "$line" == \#* ]] && continue
        case "$line" in
            WAN_IFACE=*) wan="${line#WAN_IFACE=}" ;;
            WAN_MAC=*) wan_mac="${line#WAN_MAC=}" ;;
            LAN_IFACES=\(*\)) lan_raw="${line#LAN_IFACES=(}"; lan_raw="${lan_raw%)}" ;;
            LAN_MACS=\(*\)) mac_raw="${line#LAN_MACS=(}"; mac_raw="${mac_raw%)}" ;;
            *) errors+="Neznámý nebo poškozený řádek v návrhu.\n" ;;
        esac
    done < "$plan_file"

    [[ "$wan" =~ ^[A-Za-z0-9_.:-]{1,15}$ ]] || errors+="Neplatné WAN rozhraní v návrhu.\n"
    [[ "$wan_mac" =~ ^([[:xdigit:]]{2}:){5}[[:xdigit:]]{2}$ ]] || errors+="Neplatná WAN MAC adresa v návrhu.\n"
    read -r -a lan_ifaces <<< "$lan_raw"
    read -r -a lan_macs <<< "$mac_raw"
    if (( ${#lan_ifaces[@]} == 0 || ${#lan_ifaces[@]} != ${#lan_macs[@]} )); then
        whiptail --title "$TITLE - Neplatný návrh" --msgbox \
            "Počet LAN rozhraní a MAC adres nesouhlasí nebo je seznam prázdný. Návrh nelze ověřit." 10 70
        return
    fi

    if [[ -d "/sys/class/net/$wan" && -e "/sys/class/net/$wan/device" ]]; then
        current_mac=$(cat "/sys/class/net/$wan/address" 2>/dev/null || true)
        if [[ "${current_mac,,}" != "${wan_mac,,}" ]]; then
            errors+="WAN $wan: MAC adresa se změnila (uloženo $wan_mac, nyní $current_mac).\n"
        else report+="WAN: $wan ($wan_mac) – OK\n"; fi
    else errors+="WAN rozhraní $wan nyní neexistuje nebo není fyzickou kartou.\n"; fi

    for i in "${!lan_ifaces[@]}"; do
        iface="${lan_ifaces[$i]}"; item="${lan_macs[$i]}"
        if [[ ! "$iface" =~ ^[A-Za-z0-9_.:-]{1,15}$ || ! "$item" =~ ^([[:xdigit:]]{2}:){5}[[:xdigit:]]{2}$ ]]; then
            errors+="Neplatná položka LAN v návrhu.\n"; continue
        fi
        if [[ "$iface" == "$wan" ]]; then errors+="Rozhraní $iface je současně WAN i LAN.\n"; continue; fi
        for ((j=0; j<i; j++)); do
            [[ "${lan_ifaces[$j]}" == "$iface" ]] && errors+="LAN rozhraní $iface je uvedeno vícekrát.\n"
        done
        if [[ -d "/sys/class/net/$iface" && -e "/sys/class/net/$iface/device" ]]; then
            current_mac=$(cat "/sys/class/net/$iface/address" 2>/dev/null || true)
            if [[ "${current_mac,,}" != "${item,,}" ]]; then
                errors+="LAN $iface: MAC adresa se změnila (uloženo $item, nyní $current_mac).\n"
            else report+="LAN: $iface ($item) – OK\n"; fi
        else errors+="LAN rozhraní $iface nyní neexistuje nebo není fyzickou kartou.\n"; fi
    done

    if [[ -n "$errors" ]]; then
        whiptail --title "$TITLE - Návrh neprošel kontrolou" --scrolltext --msgbox "Návrh nebyl ověřen.\n\n$errors\n$report" 20 78
    else
        whiptail --title "$TITLE - Návrh je platný" --scrolltext --msgbox "Všechna rozhraní a MAC adresy odpovídají aktuálnímu systému.\n\n$report\nToto ověřuje pouze identitu portů, nikoli síťovou konfiguraci. Nic nebylo změněno." 16 76
    fi
}


# Explain every field before opening whiptail's compact form. The form itself
# keeps short labels so it remains usable on a standard 80x24 console.
network_config_plan_help() {
    whiptail --title "$TITLE - Nápověda k IP plánu" --scrolltext --msgbox \
        "WAN port: fyzický Ethernet port připojený k modemu, VDSL bridge nebo optickému ONT. VDSL/optika se zde nerozlišuje; rozhoduje protokol níže.\\n\\nWAN IPv4 režim: dhcp = automaticky od poskytovatele; static = ruční adresa a brána; pppoe = přihlášení jménem a heslem; disabled = bez IPv4.\\n\\nWAN VLAN ID: volitelné číslo 1–4094. Zadejte jen podle údajů poskytovatele. Není to číslo portu.\\n\\nWAN IPv4 adresa/prefix a brána: vyplňte pouze pro static, např. 203.0.113.10/24 a 203.0.113.1.\\n\\nWAN IPv6 režim: auto = automaticky; dhcpv6 = DHCPv6; static = ruční adresa a brána; disabled = bez IPv6. Statická pole vyplňte jen pro static.\\n\\nLAN IPv4 adresa/prefix: adresa routeru v domácí síti, např. 192.168.10.1/24. DHCP rozsah od/do: první a poslední IPv4 adresa přidělovaná klientům, např. 192.168.10.100 až 192.168.10.200.\\n\\nLAN IPv6 prefix: lokální IPv6 síť s prefixem /64, např. fd12:3456:789a:10::/64. Režim slaac = automatické adresy klientů; dhcpv6 = DHCPv6; off = IPv6 vypnuto.\\n\\nJde pouze o návrh. Uložení ani kontrola nic neaplikují a nemění aktivní síť." 23 92
}

# Build a dual-stack configuration draft. This is data-only: no service or
# kernel configuration is written and no network command is applied.
network_config_plan_wizard() {
    local state_dir="${NETWORK_PLAN_DIR:-/var/lib/router-control}"
    local plan_file="$state_dir/ip-plan.json"
    local iface mac wan="" wan_mac="" lan_mac_csv="" lan_output="" form_output="" err_file="$TMP_DIR/ip-plan.err"
    local -a interfaces=() menu_args=() lan_args=() fields=()
    local path

    for path in /sys/class/net/*; do
        [[ -e "$path/device" ]] || continue
        iface="${path##*/}"
        [[ "$iface" =~ ^[A-Za-z0-9_.:-]{1,15}$ ]] || continue
        mac=$(cat "$path/address" 2>/dev/null || true)
        [[ "$mac" =~ ^([[:xdigit:]]{2}:){5}[[:xdigit:]]{2}$ ]] || continue
        interfaces+=("$iface")
    done
    if (( ${#interfaces[@]} < 2 )); then
        whiptail --msgbox "Pro návrh WAN/LAN jsou potřeba alespoň dvě fyzické síťové karty." 8 68
        return
    fi

    for iface in "${interfaces[@]}"; do
        menu_args+=("$iface" "MAC $(cat "/sys/class/net/$iface/address")")
    done
    wan=$(whiptail --title "$TITLE - IP plán" --menu \
        "Vyberte WAN port. Výběr je pouze návrh." 20 76 10 "${menu_args[@]}" \
        3>&1 1>&2 2>&3) || return
    wan_mac=$(cat "/sys/class/net/$wan/address" 2>/dev/null || true)
    [[ "$wan_mac" =~ ^([[:xdigit:]]{2}:){5}[[:xdigit:]]{2}$ ]] || {
        whiptail --msgbox "WAN port nemá platnou MAC adresu." 8 52
        return
    }

    for iface in "${interfaces[@]}"; do
        [[ "$iface" == "$wan" ]] && continue
        lan_args+=("$iface" "MAC $(cat "/sys/class/net/$iface/address")" "ON")
    done
    lan_output=$(whiptail --title "$TITLE - IP plán" --separate-output --checklist \
        "Vyberte porty, které budou členy budoucí LAN (bridge). Zatím se nespojují." \
        20 76 10 "${lan_args[@]}" 3>&1 1>&2 2>&3) || return
    [[ -n "$lan_output" ]] || {
        whiptail --msgbox "Vyberte alespoň jeden LAN port." 8 48
        return
    }

    local lan_csv=""
    while IFS= read -r iface; do
        [[ -n "$iface" ]] || continue
        [[ " ${interfaces[*]} " == *" $iface "* && "$iface" != "$wan" ]] || {
            whiptail --msgbox "Neplatný LAN port. Návrh nebyl uložen." 8 54
            return
        }
        mac=$(cat "/sys/class/net/$iface/address" 2>/dev/null || true)
        [[ "$mac" =~ ^([[:xdigit:]]{2}:){5}[[:xdigit:]]{2}$ ]] || {
            whiptail --msgbox "LAN port $iface nemá platnou MAC adresu." 8 58
            return
        }
        [[ -n "$lan_csv" ]] && lan_csv+=","
        [[ -n "$lan_mac_csv" ]] && lan_mac_csv+=","
        lan_csv+="$iface"
        lan_mac_csv+="$mac"
    done <<< "$lan_output"

    network_config_plan_help || return
    form_output=$(whiptail --title "$TITLE - IPv4 / IPv6 konfigurace" --form \
        "Vyplňte parametry návrhu. WAN IPv4: dhcp/static/pppoe/disabled; VLAN ID je volitelné (1-4094). WAN IPv6: auto/dhcpv6/static/disabled; LAN IPv6: slaac/dhcpv6/off. Nic se neaplikuje." \
        24 96 14 --output-separator "|" \
        "WAN IPv4 (dhcp/static/pppoe/disabled)" 1 1 "dhcp" 1 39 18 0 \
        "VLAN ID (1-4094, volitelné)" 2 1 "" 2 39 12 0 \
        "WAN IPv4 adresa/prefix" 3 1 "" 3 39 32 0 \
        "WAN IPv4 brána" 4 1 "" 4 39 32 0 \
        "WAN IPv6 (auto/dhcpv6/static/disabled)" 5 1 "auto" 5 39 18 0 \
        "WAN IPv6 adresa/prefix" 6 1 "" 6 39 42 0 \
        "WAN IPv6 brána" 7 1 "" 7 39 42 0 \
        "LAN IPv4 routeru/prefix" 8 1 "" 8 39 32 0 \
        "DHCPv4 první adresa" 9 1 "" 9 39 32 0 \
        "DHCPv4 poslední adresa" 10 1 "" 10 39 32 0 \
        "LAN IPv6 prefix (/64)" 11 1 "" 11 39 42 0 \
        "LAN IPv6 (slaac/dhcpv6/off)" 12 1 "slaac" 12 39 18 0 \
        3>&1 1>&2 2>&3) || return
    IFS='|' read -r -a fields <<< "$form_output"
    if (( ${#fields[@]} != 12 )); then
        whiptail --msgbox "Formulář nevrátil všech 12 očekávaných hodnot. Návrh nebyl uložen." 9 70
        return
    fi

    if [[ -e "$plan_file" ]]; then
        whiptail --defaultno --yesno "Návrh $plan_file již existuje. Přepsat jej?" 8 64 || return
    fi
    local -a vlan_args=()
    if [[ -n "${fields[1]}" ]]; then
        vlan_args=(--wan-vlan-id "${fields[1]}")
    fi
    : >"$err_file"
    if python3 "$SCRIPT_DIR/lib/network_config.py" create "$plan_file" \
        --wan-interface "$wan" --wan-mac "$wan_mac" \
        --wan-ipv4-mode "${fields[0]}" "${vlan_args[@]}" \
        --wan-ipv4-address "${fields[2]}" --wan-ipv4-gateway "${fields[3]}" \
        --wan-ipv6-mode "${fields[4]}" --wan-ipv6-address "${fields[5]}" --wan-ipv6-gateway "${fields[6]}" \
        --lan-interfaces "$lan_csv" --lan-macs "$lan_mac_csv" --lan-ipv4-address "${fields[7]}" \
        --dhcp4-start "${fields[8]}" --dhcp4-end "${fields[9]}" \
        --lan-ipv6-mode "${fields[11]}" --lan-ipv6-prefix "${fields[10]}" >"$err_file" 2>&1; then
        whiptail --title "$TITLE - IP plán uložen" --scrolltext --msgbox \
            "$(cat "$err_file") Soubor: $plan_file. WAN/LAN porty zatím nejsou přemostěny a konfigurace nebyla aplikována." 13 78
    else
        whiptail --title "$TITLE - Chyba validace" --scrolltext --msgbox \
            "$(cat "$err_file") Návrh nebyl uložen ani aplikován." 14 78
    fi
}

pppoe_credentials_wizard() {
    local plan_file="${NETWORK_PLAN_DIR:-/var/lib/router-control}/ip-plan.json"
    if [[ ! -d /etc/ppp || -L /etc/ppp ]]; then
        whiptail --title "$TITLE - PPPoE údaje" --msgbox \
            "Chybí bezpečný adresář /etc/ppp. Nejprve nainstalujte balíček ppp (apt install ppp)." 9 70
        return
    fi
    if [[ ! -f "$plan_file" || -L "$plan_file" ]]; then
        whiptail --title "$TITLE - PPPoE údaje" --msgbox \
            "Nejprve vytvořte a ověřte IP plán v režimu PPPoE. Soubor nebyl nalezen nebo není běžným souborem:\n$plan_file" 10 76
        return
    fi
    if [[ -e /etc/ppp/router-control/pppoe.secret || -L /etc/ppp/router-control/pppoe.secret ]]; then
        whiptail --defaultno --yesno \
            "PPPoE přihlašovací údaje již existují. Opravdu je chcete nahradit novými?" 9 66 || return
    fi

    if python3 "$SCRIPT_DIR/lib/ppp_secrets.py" configure "$plan_file"; then
        whiptail --title "$TITLE - PPPoE údaje" --msgbox \
            "Přihlašovací údaje byly uloženy do zabezpečeného úložiště PPP. Heslo není součástí IP plánu ani výpisů. Aktivní síť se nezměnila." 10 76
    else
        local result=$?
        if (( result != 130 )); then
            whiptail --title "$TITLE - PPPoE údaje" --msgbox \
                "Přihlašovací údaje nebyly uloženy. Zkontrolujte hlášení v terminálu. Aktivní síť se nezměnila." 9 74
        fi
    fi
}

pppoe_profile_prepare() {
    local plan_file="${NETWORK_PLAN_DIR:-/var/lib/router-control}/ip-plan.json"
    if [[ ! -f "$plan_file" || -L "$plan_file" ]]; then
        whiptail --title "$TITLE - PPPoE profil" --msgbox \
            "Nejprve vytvořte a ověřte IP plán v režimu PPPoE. Soubor nebyl nalezen nebo není běžným souborem:\n$plan_file" 10 76
        return
    fi

    if python3 "$SCRIPT_DIR/lib/ppp_peer.py" prepare "$plan_file"; then
        whiptail --title "$TITLE - PPPoE profil připraven" --msgbox \
            "Profil /etc/ppp/peers/router-control byl vytvořen. PPPoE spojení nebylo spuštěno. VLAN rozhraní ani aktivní síť nebyly změněny." 10 76
    else
        whiptail --title "$TITLE - PPPoE profil" --msgbox \
            "Profil nebyl připraven. Zkontrolujte hlášení v terminálu. Aktivní síť se nezměnila." 9 74
    fi
}



vlan_runtime_menu() {
    local plan_file="${NETWORK_PLAN_DIR:-/var/lib/router-control}/ip-plan.json"
    local action output
    if [[ ! -f "$plan_file" || -L "$plan_file" ]]; then
        whiptail --title "$TITLE - WAN VLAN" --msgbox \
            "Nejprve vytvořte bezpečný IP plán s WAN režimem PPPoE a VLAN ID.\n\nPlán nebyl nalezen nebo není běžným souborem:\n$plan_file" 11 76
        return
    fi
    action=$(whiptail --title "$TITLE - WAN VLAN" --menu \
        "VLAN rozhraní se vytváří pouze na WAN portu ověřeném podle MAC adresy. Vytvoření i odstranění mění běžící síť." \
        16 78 4 \
        "1" "Zobrazit stav WAN VLAN (pouze čtení)" \
        "2" "Vytvořit WAN VLAN rozhraní" \
        "3" "Odstranit spravované WAN VLAN rozhraní" \
        "4" "Zpět" 3>&1 1>&2 2>&3) || return
    case "$action" in
        1)
            output=$(python3 "$SCRIPT_DIR/lib/vlan_runtime.py" inspect "$plan_file" 2>&1)
            whiptail --title "$TITLE - Stav WAN VLAN" --scrolltext --msgbox "$output" 14 76
            ;;
        2)
            if [[ ! -f "$plan_file" || -L "$plan_file" ]]; then
                whiptail --title "$TITLE - PPPoE spojení" --msgbox \
                    "Nejprve vytvořte bezpečný IP plán v režimu PPPoE.\\nSoubor nebyl nalezen nebo není běžným souborem:\\n$plan_file" 10 76
                return
            fi
            whiptail --defaultno --yesno \
                "Opravdu vytvořit a zapnout WAN VLAN rozhraní podle uloženého IP plánu?\n\nTato akce mění běžící síť. Cizí existující rozhraní nebude převzato.\nPřed pokračováním ověřte fyzické WAN zapojení." 13 74 || return
            output=$(python3 "$SCRIPT_DIR/lib/vlan_runtime.py" create "$plan_file" --confirm 2>&1)
            whiptail --title "$TITLE - Vytvoření WAN VLAN" --scrolltext --msgbox "$output" 14 76
            ;;
        3)
            whiptail --defaultno --yesno \
                "Opravdu odstranit WAN VLAN rozhraní evidované jako vytvořené router-control?\n\nOdstranění může přerušit PPPoE nebo jiné spojení využívající toto rozhraní." 11 74 || return
            output=$(python3 "$SCRIPT_DIR/lib/vlan_runtime.py" remove "$plan_file" --confirm 2>&1)
            whiptail --title "$TITLE - Odstranění WAN VLAN" --scrolltext --msgbox "$output" 14 76
            ;;
        4) return ;;
    esac
}

pppoe_runtime_menu() {
    local plan_file="${NETWORK_PLAN_DIR:-/var/lib/router-control}/ip-plan.json"
    local action output
    action=$(whiptail --title "$TITLE - PPPoE spojení" --menu \
        "Připojení může změnit výchozí trasu a DNS. Odpojení nemusí obnovit původní hodnoty." \
        18 80 5 \
        "1" "Zobrazit stav spravovaného PPPoE spojení" \
        "2" "Připojit přes PPPoE" \
        "3" "Odpojit spravované PPPoE spojení" \
        "4" "Vyčistit starou evidenci PPPoE" \
        "5" "Zpět" 3>&1 1>&2 2>&3) || return
    case "$action" in
        1)
            output=$(python3 "$SCRIPT_DIR/lib/ppp_runtime.py" status 2>&1)
            whiptail --title "$TITLE - Stav PPPoE" --scrolltext --msgbox "$output" 12 76
            ;;
        2)
            whiptail --defaultno --yesno \
                "Spustit PPPoE podle připraveného profilu?\n\nPřed spuštěním proběhne kontrola připravenosti. PPPoE může změnit výchozí trasu a DNS (defaultroute/usepeerdns). Pokud používáte VLAN, musí být již vytvořena a ověřena.\n\nPokračovat?" 16 76 || return
            output=$(python3 "$SCRIPT_DIR/lib/ppp_runtime.py" connect "$plan_file" --confirm 2>&1)
            whiptail --title "$TITLE - PPPoE připojení" --scrolltext --msgbox "$output" 16 78
            ;;
        3)
            whiptail --defaultno --yesno \
                "Odpojit pouze PPPoE proces evidovaný jako spuštěný router-control?\n\nCizí procesy pppd nebudou ukončeny. Odpojení nemusí obnovit předchozí výchozí trasu ani DNS." 13 76 || return
            output=$(python3 "$SCRIPT_DIR/lib/ppp_runtime.py" disconnect --confirm 2>&1)
            whiptail --title "$TITLE - PPPoE odpojení" --scrolltext --msgbox "$output" 14 78
            ;;
        4)
            whiptail --defaultno --yesno \
                "Odstranit pouze zastaralý soubor evidence PPPoE, pokud evidovaný PID již v /proc vůbec neexistuje?\\n\\nPokud PID existuje, ale patří jinému procesu nebo jej nelze ověřit, cleanup se zablokuje. Žádný proces nebude ukončen.\\n\\nPokračovat?" 14 78 || return
            output=$(python3 "$SCRIPT_DIR/lib/ppp_runtime.py" cleanup-stale --confirm 2>&1)
            whiptail --title "$TITLE - Vyčištění evidence PPPoE" --scrolltext --msgbox "$output" 14 78
            ;;
        5) return ;;
    esac
}

pppoe_preflight_check() {
    local plan_file="${NETWORK_PLAN_DIR:-/var/lib/router-control}/ip-plan.json"
    local report_file="$TMP_DIR/pppoe-preflight.txt"

    if [[ ! -f "$plan_file" || -L "$plan_file" ]]; then
        whiptail --title "$TITLE - PPPoE kontrola" --msgbox \
            "Nejprve vytvořte bezpečný IPv4/IPv6 návrh v režimu PPPoE.\nSoubor nebyl nalezen nebo není běžným souborem:\n$plan_file" 11 76
        return
    fi

    if python3 "$SCRIPT_DIR/lib/ppp_preflight.py" "$plan_file" >"$report_file" 2>&1; then
        whiptail --title "$TITLE - PPPoE připravenost" --scrolltext --msgbox "$(cat "$report_file")" 22 78
    else
        whiptail --title "$TITLE - PPPoE kontrola vyžaduje pozornost" --scrolltext --msgbox "$(cat "$report_file")" 22 78
    fi
}

network_config_plan_check() {
    local plan_file="${NETWORK_PLAN_DIR:-/var/lib/router-control}/ip-plan.json"
    local err_file="$TMP_DIR/ip-plan-check.err"
    if [[ ! -e "$plan_file" ]]; then
        whiptail --msgbox "IP návrh nebyl nalezen: $plan_file" 8 68
        return
    fi
    if python3 "$SCRIPT_DIR/lib/network_config.py" validate "$plan_file" >"$err_file" 2>&1; then
        whiptail --title "$TITLE - IP plán je platný" --scrolltext --msgbox \
            "$(cat "$err_file") Uložené hodnoty: $(cat "$plan_file") Aktivní síť se nezměnila." 22 82
    else
        whiptail --title "$TITLE - Chybný IP plán" --scrolltext --msgbox \
            "$(cat "$err_file") Aktivní síť se nezměnila." 12 78
    fi
}


# Read-only LAN bridge preflight. It never creates a bridge or changes links.
lan_bridge_preflight() {
    local plan_file="${IP_PLAN_FILE:-/var/lib/router-control/ip-plan.json}"
    local err_file="$TMP_DIR/lan-preflight.err"
    if [[ ! -f "$plan_file" || -L "$plan_file" ]]; then
        whiptail --title "$TITLE - Kontrola LAN bridge" --msgbox \
            "Uložený IP plán nebyl nalezen nebo není bezpečným běžným souborem:\\n$plan_file" 10 72
        return 1
    fi
    if ! python3 "$SCRIPT_DIR/lib/network_preflight.py" "$plan_file" >"$err_file" 2>&1; then
        whiptail --title "$TITLE - LAN bridge není připraven" --scrolltext --msgbox \
            "$(cat "$err_file")\\n\\nBridge nebyl vytvořen a aktivní síť nebyla změněna." 20 78
        return 1
    fi
    whiptail --title "$TITLE - LAN bridge předběžně ověřen" --scrolltext --msgbox \
        "$(cat "$err_file")\\n\\nJde pouze o předběžnou kontrolu. Bridge nebyl vytvořen a síť nebyla změněna." 18 78
}

net_backend_menu() {
    local CURRENT HAS_NETD HAS_IFUP CFG_NETD CFG_IFUP CHOICE ERR_FILE
    ERR_FILE="$TMP_DIR/net_backend.err"

    CURRENT=$(detect_net_backend 2>/dev/null || echo "neznámý")
    HAS_NETD=$(unit_exists "systemd-networkd.service" && echo "ano" || echo "ne")
    HAS_IFUP=$(unit_exists "networking.service" && echo "ano" || echo "ne")

    CFG_NETD=$(has_systemd_networkd_config && echo "OK" || echo "CHYBÍ")
    CFG_IFUP=$(has_ifupdown_config && echo "OK" || echo "CHYBÍ")

    CHOICE=$(whiptail --title "$TITLE - Správce sítě" --menu \
        "Aktivní: $CURRENT\nnetworkd: unit=$HAS_NETD, conf=$CFG_NETD | ifupdown: unit=$HAS_IFUP, conf=$CFG_IFUP\n(Změna se neaplikuje hned, SSH zůstává nedotčeno.)" \
        22 82 8 \
        "1" "Ověřit a povolit systemd-networkd (vyžaduje *.network)" \
        "2" "Ověřit a povolit ifupdown / networking (vyžaduje interfaces)" \
        "3" "Zálohovat konfigurace před změnou" \
        "4" "Zakázat neaktivního správce sítě (bezpečnostní krok 2)" \
        "5" "Zobrazit fyzické síťové porty (MAC, link, rychlost)" \
        "6" "Průvodce: připravit návrh WAN/LAN" \
        "7" "Zkontrolovat uložený návrh WAN/LAN portů" \
        "8" "Průvodce: připravit IPv4/IPv6 a DHCP návrh" \
        "9" "Zkontrolovat uložený IPv4/IPv6 návrh" \
        "10" "Nastavit PPPoE přihlašovací údaje" \
        "11" "Připravit PPPoE profil (bez připojení)" \
        "12" "Zkontrolovat připravenost PPPoE (pouze čtení)" \
        "13" "Správa WAN VLAN" \
        "14" "Správa PPPoE spojení" \
        "15" "Kontrola připravenosti LAN bridge (pouze čtení)" \
        "16" "Zpět" 3>&1 1>&2 2>&3) || return

    case "$CHOICE" in
        1)
            if [[ "$HAS_NETD" != "ano" ]]; then
                whiptail --msgbox "systemd-networkd není nainstalován." 8 48
                return
            fi
            if ! has_systemd_networkd_config; then
                whiptail --title "Chybí konfigurace" --msgbox \
                    "V $NETWORKD_DIR nebyl nalezen žádný neprázdný soubor *.network.\nPovolení systemd-networkd bylo zablokováno." 10 66
                return
            fi

            whiptail --defaultno --yesno \
                "Konfigurace $NETWORKD_DIR/*.network nalezena.\nPovolit systemd-networkd při startu?\n\nStávající běžící síť nebude automaticky vypnuta." \
                12 64 || return

            : >"$ERR_FILE"
            if systemctl enable systemd-networkd >"$ERR_FILE" 2>&1; then
                whiptail --msgbox "systemd-networkd povolen.\nOvěřte rozhraní a restart proveďte z konzole." 10 62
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
                whiptail --title "Chybí konfigurace" --msgbox \
                    "Nebyla nalezena platná konfigurace v $IFUPDOWN_MAIN ani $IFUPDOWN_DIR.\nPovolení networking bylo zablokováno." 10 68
                return
            fi

            whiptail --defaultno --yesno \
                "Konfigurace ifupdown nalezena.\nPovolit networking při startu?\n\nStávající běžící síť nebude automaticky vypnuta." \
                12 64 || return

            : >"$ERR_FILE"
            if systemctl enable networking >"$ERR_FILE" 2>&1; then
                whiptail --msgbox "networking povolen.\nOvěřte rozhraní a restart proveďte z konzole." 10 62
            else
                show_cmd_error "Chyba networking" "$ERR_FILE" "Nepodařilo se povolit networking."
            fi
            ;;
        3) backup_configs ;;
        4)
            local TO_DISABLE=""
            if systemctl is-active --quiet systemd-networkd 2>/dev/null && \
               systemctl is-enabled --quiet networking 2>/dev/null && \
               has_systemd_networkd_config; then
                TO_DISABLE="networking"
            elif systemctl is-active --quiet networking 2>/dev/null && \
                 systemctl is-enabled --quiet systemd-networkd 2>/dev/null && \
                 has_ifupdown_config; then
                TO_DISABLE="systemd-networkd"
            fi

            if [[ -z "$TO_DISABLE" ]]; then
                whiptail --msgbox \
                    "Není co bezpečně zakázat (chybí aktivní správce, ověřená konfigurace nebo záložní jednotka)." \
                    10 68
                return
            fi

            whiptail --defaultno --yesno \
                "Zakázat neaktivní službu '$TO_DISABLE' při startu?\nAktivní správce zůstane beze změny." 10 62 || return

            : >"$ERR_FILE"
            if systemctl disable "$TO_DISABLE" >"$ERR_FILE" 2>&1; then
                whiptail --msgbox "Služba $TO_DISABLE byla zakázána." 8 48
            else
                show_cmd_error "Chyba disable" "$ERR_FILE" "Nepodařilo se zakázat $TO_DISABLE."
            fi
            ;;
        5) show_physical_interfaces ;;
        6) network_plan_wizard ;;
        7) network_plan_check ;;
        8) network_config_plan_wizard ;;
        9) network_config_plan_check ;;
        10) pppoe_credentials_wizard ;;
        11) pppoe_profile_prepare ;;
        12) pppoe_preflight_check ;;
        13) vlan_runtime_menu ;;
        14) pppoe_runtime_menu ;;
        15) lan_bridge_preflight ;;\n        16) return ;;
    esac
}
