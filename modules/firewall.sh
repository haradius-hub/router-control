#!/usr/bin/env bash
set -u


# Read-only view of the currently loaded nftables ruleset. Counters are
# displayed when the rules themselves contain a counter statement.
show_nft_ruleset() {
    local output
    if ! command -v nft >/dev/null 2>&1; then
        whiptail --title "$TITLE - Aktivní firewall" --msgbox "Příkaz nft není nainstalován." 8 52
        return
    fi
    output=$(nft -a list ruleset 2>&1) || {
        whiptail --title "$TITLE - Chyba firewallu" --scrolltext --msgbox "$output" 18 76
        return
    }
    [[ -n "$output" ]] || output="Aktivní nftables ruleset je prázdný."
    whiptail --title "$TITLE - Aktivní nftables ruleset" --scrolltext --msgbox \
        "$output\\n\\nPoznámka: počítadla paketů jsou zobrazena pouze u pravidel, která obsahují příkaz counter." 24 86
}

validate_nft_config() {
    local output
    output=$(python3 "$SCRIPT_DIR/lib/firewall_preflight.py" "$nft_conf" 2>&1) || {
        whiptail --title "$TITLE - Kontrola nftables" --scrolltext --msgbox "$output" 16 76
        return 1
    }
    whiptail --title "$TITLE - Kontrola nftables" --scrolltext --msgbox "$output" 12 76
}

firewall_menu() {
    local err_file="$TMP_DIR/firewall.err"
    local nft_conf="${NFT_CONF:-/etc/nftables.conf}"
    local caddy_conf="${CADDY_CONF:-/etc/caddy/Caddyfile}"

    while true; do
        local choice
        choice=$(whiptail --title "$TITLE - Firewall a proxy" --menu "Vyberte akci:" 22 80 10 \
            "1" "Upravit nftables ($nft_conf)" \
            "2" "Pouze ověřit konfiguraci nftables" \
            "3" "Ověřit a načíst nftables do systému" \
            "4" "Upravit Caddyfile ($caddy_conf)" \
            "5" "Validovat a obnovit Caddy" \
            "6" "Zobrazit aktivní pravidla a počítadla" \
            "7" "Zálohovat konfigurace" \
            "8" "Obnovit konfiguraci ze zálohy" \
            "9" "Zpět" 3>&1 1>&2 2>&3) || break

        case "$choice" in
            1) open_editor "$nft_conf" ;;
            2) validate_nft_config ;;
            3)
                if ! validate_nft_config; then
                    continue
                fi
                if ! whiptail --title "$TITLE - Potvrzení změny firewallu" --defaultno --yesno \
                    "Nyní budou pravidla nftables načtena do běžícího systému.\\n\\nChybná pravidla mohou přerušit síťové spojení nebo vzdálenou správu. Před pokračováním zajistěte lokální přístup k routeru.\\n\\nPokračovat?" 15 76; then
                    continue
                fi
                : >"$err_file"
                if systemctl reload nftables >"$err_file" 2>&1; then
                    whiptail --msgbox "Požadavek na reload nftables byl úspěšně předán systemd." 9 62
                else
                    show_cmd_error "Chyba reloadu nftables" "$err_file" \
                        "systemctl reload nftables selhal (zkontrolujte 'journalctl -u nftables')."
                fi
                ;;
            4) open_editor "$caddy_conf" ;;
            5)
                : >"$err_file"
                if ! command -v caddy >/dev/null 2>&1; then
                    whiptail --msgbox "Caddy není nainstalován." 8 42
                elif ! caddy validate --config "$caddy_conf" >"$err_file" 2>&1; then
                    show_cmd_error "Chyba v Caddyfile" "$err_file" "Validace Caddyfile selhala."
                elif whiptail --title "$TITLE - Potvrzení Caddy" --defaultno --yesno \
                    "Konfigurace Caddy prošla validací. Obnovit nyní službu Caddy?" 10 66; then
                    if systemctl reload caddy >"$err_file" 2>&1 || systemctl restart caddy >"$err_file" 2>&1; then
                        whiptail --msgbox "Caddy byl obnoven." 8 44
                    else
                        show_cmd_error "Chyba Caddy" "$err_file" \
                            "Reload/restart Caddy selhal (zkontrolujte 'journalctl -u caddy')."
                    fi
                fi
                ;;
            6) show_nft_ruleset ;;
            7) backup_configs ;;
            8) restore_backup ;;
            9) break ;;
        esac
    done
}
