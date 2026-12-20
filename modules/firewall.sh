#!/usr/bin/env bash
set -u

firewall_menu() {
    local err_file="$TMP_DIR/firewall.err"
    local nft_conf="${NFT_CONF:-/etc/nftables.conf}"
    local caddy_conf="${CADDY_CONF:-/etc/caddy/Caddyfile}"

    while true; do
        local choice
        choice=$(whiptail --title "$TITLE - Firewall a proxy" --menu "Vyberte akci:" 18 70 7 \
            "1" "Upravit nftables ($nft_conf)" \
            "2" "Validovat a načíst nftables (nft -c + reload)" \
            "3" "Upravit Caddyfile ($caddy_conf)" \
            "4" "Validovat a obnovit Caddy" \
            "5" "Zálohovat konfigurace" \
            "6" "Obnovit konfiguraci ze zálohy" \
            "7" "Zpět" 3>&1 1>&2 2>&3) || break

        case "$choice" in
            1) open_editor "$nft_conf" ;;
            2)
                : >"$err_file"
                if nft -c -f "$nft_conf" >"$err_file" 2>&1; then
                    : >"$err_file"
                    if systemctl reload nftables >"$err_file" 2>&1; then
                        whiptail --msgbox "Firewall úspěšně načten." 8 44
                    else
                        show_cmd_error "Chyba reloadu nftables" "$err_file" \
                            "systemctl reload nftables selhal (zkontrolujte 'journalctl -u nftables')."
                    fi
                else
                    show_cmd_error "Chyba v nftables.conf" "$err_file" "Validace nftables.conf selhala."
                fi
                ;;
            3) open_editor "$caddy_conf" ;;
            4)
                : >"$err_file"
                if ! command -v caddy >/dev/null 2>&1; then
                    whiptail --msgbox "Caddy není nainstalován." 8 42
                elif ! caddy validate --config "$caddy_conf" >"$err_file" 2>&1; then
                    show_cmd_error "Chyba v Caddyfile" "$err_file" "Validace Caddyfile selhala."
                elif systemctl reload caddy >"$err_file" 2>&1 || systemctl restart caddy >"$err_file" 2>&1; then
                    whiptail --msgbox "Caddy ověřen a obnoven." 8 44
                else
                    show_cmd_error "Chyba Caddy" "$err_file" \
                        "Reload/restart Caddy selhal (zkontrolujte 'journalctl -u caddy')."
                fi
                ;;
            5) backup_configs ;;
            6) restore_backup ;;
            7) break ;;
        esac
    done
}
