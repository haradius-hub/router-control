#!/usr/bin/env bash
# Read-only end-to-end checks for the installed broker. No service/config changes.
set -Eeuo pipefail
SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd -- "$SCRIPT_DIR/.." && pwd)"
CLIENT="$ROOT_DIR/lib/privileged_broker_client.py"
failures=0

fail() { printf '[FAIL] %s\n' "$1" >&2; failures=$((failures + 1)); }
pass() { printf '[ OK ] %s\n' "$1"; }

if ! command -v python3 >/dev/null 2>&1; then
    fail "python3 není dostupný"
    exit 1
fi
if [[ ! -f "$CLIENT" ]]; then
    fail "Chybí broker klient: $CLIENT"
    exit 1
fi
if ! command -v systemctl >/dev/null 2>&1; then
    fail "systemctl není dostupný; nelze ověřit stav broker služby"
    exit 1
fi
if systemctl is-active --quiet router-control-broker.service; then
    pass "systemd broker služba je active"
else
    fail "systemd broker služba neběží"
fi

check_action() {
    local action="$1" marker="$2" output
    if output="$(python3 "$CLIENT" "$action" 2>&1)"; then
        if [[ "$output" == *"$marker"* ]]; then
            pass "broker akce $action vrací očekávaný výstup"
        else
            fail "broker akce $action neobsahuje očekávaný údaj: $marker"
        fi
    else
        fail "broker akce $action selhala: $output"
    fi
}
check_action metrics "router_control_up 1"
check_action status "Provozní doba"
check_action diagnostics "IPv4 trasy"

printf '\nVýsledek: %d chyb. Kontrola nic neměnila.\n' "$failures"
(( failures == 0 ))
