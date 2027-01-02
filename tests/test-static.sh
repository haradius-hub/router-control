#!/usr/bin/env bash
set -Eeuo pipefail
trap 'rc=$?; printf "Statický test selhal (exit %s): %s\\n" "$rc" "$BASH_COMMAND" >&2' ERR
ROOT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
core=(system backup network dhcp firewall security diagnostics maintenance)
extra=(easter_eggs interfaces ssh backup_verify sysctl)
for m in "${core[@]}"; do
    [[ -f "$ROOT_DIR/modules/$m.sh" ]] || { echo "Chybí základní modul: $m" >&2; exit 1; }
done
for m in "${extra[@]}"; do
    [[ -f "$ROOT_DIR/modules/extra/$m.sh" ]] || { echo "Chybí doplněk: $m" >&2; exit 1; }
done
grep -q 'CORE_MODULES=' "$ROOT_DIR/router-menu"
grep -q 'EXTRA_MODULES_DIR="$SCRIPT_DIR/modules/extra"' "$ROOT_DIR/router-menu"
grep -q 'DISABLED_MODULES=()' "$ROOT_DIR/config/router.conf"
grep -q "v$(cat "$ROOT_DIR/VERSION")" "$ROOT_DIR/config/router.conf"
grep -q 'write_archive_checksum' "$ROOT_DIR/modules/backup.sh"
grep -q 'sha256sum -c' "$ROOT_DIR/modules/extra/backup_verify.sh"
grep -q 'network_plan_wizard()' "$ROOT_DIR/modules/network.sh"
grep -q 'network_plan_wizard ;;' "$ROOT_DIR/modules/network.sh"
grep -q 'network_plan_check()' "$ROOT_DIR/modules/network.sh"
grep -q 'network_plan_check ;;' "$ROOT_DIR/modules/network.sh"
grep -q 'network_config_plan_help()' "$ROOT_DIR/modules/network.sh"
grep -q 'network_config_plan_help || return' "$ROOT_DIR/modules/network.sh"
grep -q 'VDSL bridge nebo optickému ONT' "$ROOT_DIR/modules/network.sh"
grep -q 'WAN IPv4 (dhcp/static/pppoe/disabled)' "$ROOT_DIR/modules/network.sh"
grep -q 'WAN IPv6 (auto/dhcpv6/static/disabled)' "$ROOT_DIR/modules/network.sh"
grep -q 'network_config_plan_wizard()' "$ROOT_DIR/modules/network.sh"
grep -q 'dhcp/static/pppoe/disabled' "$ROOT_DIR/modules/network.sh"
grep -q -- '--wan-vlan-id' "$ROOT_DIR/modules/network.sh"
grep -q 'network_config_plan_wizard ;;' "$ROOT_DIR/modules/network.sh"
grep -q 'network_config_plan_check()' "$ROOT_DIR/modules/network.sh"
grep -q 'network_config_plan_check ;;' "$ROOT_DIR/modules/network.sh"
grep -q 'pppoe_credentials_wizard()' "$ROOT_DIR/modules/network.sh"
grep -q 'ppp_secrets.py" configure' "$ROOT_DIR/modules/network.sh"
grep -q 'F2 jej dočasně zobrazí nebo znovu skryje' "$ROOT_DIR/lib/ppp_secrets.py"
grep -q '10) pppoe_credentials_wizard ;;' "$ROOT_DIR/modules/network.sh"
grep -q 'pppoe_profile_prepare()' "$ROOT_DIR/modules/network.sh"
grep -q 'ppp_peer.py" prepare' "$ROOT_DIR/modules/network.sh"
grep -q '11) pppoe_profile_prepare ;;' "$ROOT_DIR/modules/network.sh"
grep -q 'pppoe_preflight_check()' "$ROOT_DIR/modules/network.sh"
grep -q 'ppp_preflight.py' "$ROOT_DIR/modules/network.sh"
grep -q '12) pppoe_preflight_check ;;' "$ROOT_DIR/modules/network.sh"
grep -q 'vlan_runtime_menu()' "$ROOT_DIR/modules/network.sh"
grep -q '13) vlan_runtime_menu ;;' "$ROOT_DIR/modules/network.sh"
grep -q 'pppoe_runtime_menu()' "$ROOT_DIR/modules/network.sh"
grep -q '14) pppoe_runtime_menu ;;' "$ROOT_DIR/modules/network.sh"
grep -q 'ppp_runtime.py' "$ROOT_DIR/modules/network.sh"
grep -q '_open_secure_log' "$ROOT_DIR/lib/ppp_runtime.py"
grep -q '_inspect_ppp_link' "$ROOT_DIR/lib/ppp_runtime.py"
grep -q 'lan_bridge_preflight()' "$ROOT_DIR/modules/network.sh"
grep -q 'network_preflight.py' "$ROOT_DIR/modules/network.sh"
grep -q 'lan_bridge_preflight ;;' "$ROOT_DIR/modules/network.sh"
grep -q 'inspect_lan_bridge_readiness' "$ROOT_DIR/lib/network_preflight.py"
grep -q 'route.*show.*table.*all' "$ROOT_DIR/lib/network_preflight.py"
grep -q 'administrativně UP' "$ROOT_DIR/lib/network_preflight.py"
grep -q 'test_route_through_lan_port_blocks_bridge_readiness' "$ROOT_DIR/tests/test_network_preflight.py"
grep -q 'test_wan_mac_mismatch_blocks_readiness' "$ROOT_DIR/tests/test_network_preflight.py"
[[ -f "$ROOT_DIR/tests/test_network_preflight.py" ]]
grep -q 'test_status_reports_link_only_from_fresh_managed_log' "$ROOT_DIR/tests/test_ppp_runtime.py"
grep -q 'test_connect_refuses_symlink_log' "$ROOT_DIR/tests/test_ppp_runtime.py"
grep -q 'test_connect_refuses_non_regular_log' "$ROOT_DIR/tests/test_ppp_runtime.py"
grep -q 'cleanup_stale_instance' "$ROOT_DIR/lib/ppp_runtime.py"
grep -q 'test_cleanup_refuses_pid_reuse' "$ROOT_DIR/tests/test_ppp_runtime.py"
grep -q 'ChatGPT (OpenAI)' "$ROOT_DIR/AUTHORS.md"
grep -q 'Gemini (Google)' "$ROOT_DIR/AUTHORS.md"
[[ -f "$ROOT_DIR/lib/ppp_runtime.py" ]]
[[ -f "$ROOT_DIR/tests/test_ppp_runtime.py" ]]
grep -q 'vlan_runtime.py' "$ROOT_DIR/modules/network.sh"
[[ -f "$ROOT_DIR/lib/vlan_runtime.py" ]]
[[ -f "$ROOT_DIR/tests/test_vlan_runtime.py" ]]
grep -q 'povinné potvrzení' "$ROOT_DIR/lib/vlan_runtime.py"
[[ -f "$ROOT_DIR/lib/ppp_peer.py" ]]
[[ -f "$ROOT_DIR/lib/ppp_preflight.py" ]]
[[ -f "$ROOT_DIR/tests/test_ppp_peer.py" ]]
[[ -f "$ROOT_DIR/tests/test_ppp_preflight.py" ]]
[[ -f "$ROOT_DIR/lib/ppp_secrets.py" ]]
[[ -f "$ROOT_DIR/tests/test_ppp_secrets.py" ]]
grep -q 'without sourcing' "$ROOT_DIR/modules/network.sh"
grep -q 'Síťová konfigurace nebyla změněna' "$ROOT_DIR/modules/network.sh"
grep -q 'show_nft_ruleset()' "$ROOT_DIR/modules/firewall.sh"
grep -q 'show_nft_ruleset ;;' "$ROOT_DIR/modules/firewall.sh"
grep -q 'validate_dnsmasq_config()' "$ROOT_DIR/modules/dhcp.sh"
grep -q 'dnsmasq --test --conf-file=' "$ROOT_DIR/modules/dhcp.sh"
grep -q 'Pouze ověřit konfiguraci dnsmasq' "$ROOT_DIR/modules/dhcp.sh"
[[ -f "$ROOT_DIR/lib/ip_validation.py" ]]
[[ -f "$ROOT_DIR/lib/network_config.py" ]]
[[ -f "$ROOT_DIR/tests/test_network_config.py" ]]
[[ -f "$ROOT_DIR/tests/test_ip_validation.py" ]]
[[ -s "$ROOT_DIR/LICENSE" ]]
grep -q 'GNU GENERAL PUBLIC LICENSE' "$ROOT_DIR/LICENSE"
grep -q 'GPL-3.0-or-later' "$ROOT_DIR/README.md"
grep -q 'Jan Hošek' "$ROOT_DIR/AUTHORS.md"
grep -q 'THIRD_PARTY_NOTICES.md' "$ROOT_DIR/README.md"
grep -q 'legal_info_menu()' "$ROOT_DIR/router-menu"
grep -q '15) legal_info_menu ;;' "$ROOT_DIR/router-menu"
[[ -f "$ROOT_DIR/lib/easter_eggs.py" ]]
[[ -f "$ROOT_DIR/tests/test_easter_eggs.py" ]]
[[ -f "$ROOT_DIR/docs/EASTER_EGGS.md" ]]
[[ -f "$ROOT_DIR/lib/extra_module_guard.py" ]]
[[ -f "$ROOT_DIR/tests/test_extra_module_guard.py" ]]
grep -q "extra_module_guard.py" "$ROOT_DIR/router-menu"
grep -q "expected-uid 0" "$ROOT_DIR/router-menu"
grep -q "verify_extra_module" "$ROOT_DIR/lib/extra_module_guard.py"
grep -q "st_nlink != 1" "$ROOT_DIR/lib/extra_module_guard.py"
[[ -f "$ROOT_DIR/config/extra-modules.sha256" ]]
grep -q -- "--manifest" "$ROOT_DIR/router-menu"
grep -q "verify_extra_module_manifest" "$ROOT_DIR/lib/extra_module_guard.py"
grep -q "test_rejects_modified_module" "$ROOT_DIR/tests/test_extra_module_guard.py"
grep -q "test_rejects_unlisted_extra_module" "$ROOT_DIR/tests/test_extra_module_guard.py"
[[ -f "$ROOT_DIR/docs/MODULE_TRUST_SECURITY.md" ]]
grep -q "source" "$ROOT_DIR/docs/MODULE_TRUST_SECURITY.md"
grep -q "root" "$ROOT_DIR/docs/MODULE_TRUST_SECURITY.md"
grep -q "Ed25519" "$ROOT_DIR/docs/MODULE_TRUST_SECURITY.md"
grep -q "Svátky a Easter Eggy" "$ROOT_DIR/modules/extra/easter_eggs.sh"
grep -q "Ručníkový den" "$ROOT_DIR/lib/easter_eggs.py"
[[ -f "$ROOT_DIR/lib/access_control.py" ]]
[[ -f "$ROOT_DIR/lib/monitoring_exporter.py" ]]
[[ -f "$ROOT_DIR/tests/test_access_control.py" ]]
[[ -f "$ROOT_DIR/tests/test_monitoring_exporter.py" ]]
grep -q 'router-control-admin' "$ROOT_DIR/lib/access_control.py"
grep -q 'router-control-operator' "$ROOT_DIR/lib/access_control.py"
grep -q 'router-control-monitor' "$ROOT_DIR/lib/access_control.py"
grep -q 'read_metrics' "$ROOT_DIR/lib/access_control.py"
grep -q 'router_control_network_receive_bytes_total' "$ROOT_DIR/lib/monitoring_exporter.py"
grep -q 'router_control_filesystem_bytes' "$ROOT_DIR/lib/monitoring_exporter.py"

[[ -f "$ROOT_DIR/lib/user_management.py" ]]
[[ -f "$ROOT_DIR/tests/test_user_management.py" ]]
grep -q 'user_management_menu()' "$ROOT_DIR/router-menu"
grep -q 'user_management.py" assign' "$ROOT_DIR/router-menu"
grep -q '16) user_management_menu' "$ROOT_DIR/router-menu"
grep -q 'gpasswd' "$ROOT_DIR/lib/user_management.py"
grep -q 'usermod' "$ROOT_DIR/lib/user_management.py"
grep -q 'Změní se pouze spravované skupiny' "$ROOT_DIR/router-menu"

[[ -f "$ROOT_DIR/lib/privileged_broker.py" ]]
[[ -f "$ROOT_DIR/tests/test_privileged_broker.py" ]]
grep -q 'def authorize_action' "$ROOT_DIR/lib/privileged_broker.py"
grep -q 'ACTION_CAPABILITIES' "$ROOT_DIR/lib/privileged_broker.py"
grep -q 'unknown_action' "$ROOT_DIR/lib/privileged_broker.py"
grep -q 'SO_PEERCRED' "$ROOT_DIR/lib/privileged_broker.py"

[[ -f "$ROOT_DIR/lib/privileged_broker_server.py" ]]
[[ -f "$ROOT_DIR/tests/test_privileged_broker_server.py" ]]
grep -q 'SO_PEERCRED' "$ROOT_DIR/lib/privileged_broker_server.py"
grep -q 'READ_ONLY_ACTIONS' "$ROOT_DIR/lib/privileged_broker_server.py"
grep -q 'MAX_REQUEST_BYTES' "$ROOT_DIR/lib/privileged_broker_server.py"
grep -q 'action_not_available' "$ROOT_DIR/tests/test_privileged_broker_server.py"

grep -q "router-control-broker" "$ROOT_DIR/lib/user_management.py"
grep -q "os.chmod(path, 0o660)" "$ROOT_DIR/lib/privileged_broker_server.py"
grep -q "TRANSPORT_GROUP" "$ROOT_DIR/lib/privileged_broker_server.py"

[[ -f "$ROOT_DIR/lib/privileged_broker_client.py" ]]
[[ -f "$ROOT_DIR/tests/test_privileged_broker_client.py" ]]
[[ -f "$ROOT_DIR/systemd/router-control-broker.service" ]]
grep -q 'CapabilityBoundingSet=CAP_CHOWN' "$ROOT_DIR/systemd/router-control-broker.service"
grep -q 'RestrictAddressFamilies=AF_UNIX' "$ROOT_DIR/systemd/router-control-broker.service"
grep -q 'def request' "$ROOT_DIR/lib/privileged_broker_client.py"

[[ -f "$ROOT_DIR/lib/broker_readonly.py" ]]
[[ -f "$ROOT_DIR/tests/test_broker_readonly.py" ]]
grep -q 'collect_status' "$ROOT_DIR/lib/privileged_broker_server.py"
grep -q 'collect_diagnostics' "$ROOT_DIR/lib/privileged_broker_server.py"
grep -q 'diagnostics' "$ROOT_DIR/lib/privileged_broker_client.py"

[[ -f "$ROOT_DIR/lib/preflight.py" ]]
[[ -f "$ROOT_DIR/tests/test_preflight.py" ]]
grep -q 'předletová kontrola' "$ROOT_DIR/lib/preflight.py"

[[ -f "$ROOT_DIR/scripts/hardware-smoke-test.sh" ]]
bash -n "$ROOT_DIR/scripts/hardware-smoke-test.sh"
grep -q 'Kontrola nic neměnila' "$ROOT_DIR/scripts/hardware-smoke-test.sh"

[[ -f "$ROOT_DIR/lib/firewall_preflight.py" ]]
[[ -f "$ROOT_DIR/tests/test_firewall_preflight.py" ]]
grep -q 'nft", "-c", "-f"' "$ROOT_DIR/lib/firewall_preflight.py"
grep -q 'Pouze ověřit konfiguraci nftables' "$ROOT_DIR/modules/firewall.sh"
grep -q 'Potvrzení změny firewallu' "$ROOT_DIR/modules/firewall.sh"

[[ -f "$ROOT_DIR/lib/extra_module_config.py" ]]
[[ -f "$ROOT_DIR/tests/test_extra_module_config.py" ]]
[[ -f "$ROOT_DIR/docs/DEVELOPING_MODULES.md" ]]
grep -q 'extra_modules_menu()' "$ROOT_DIR/router-menu"
grep -q '17) extra_modules_menu ;;' "$ROOT_DIR/router-menu"
grep -q 'extra_module_config.py' "$ROOT_DIR/router-menu"
grep -q 'source' "$ROOT_DIR/docs/DEVELOPING_MODULES.md"
grep -q 'stejná oprávnění' "$ROOT_DIR/docs/DEVELOPING_MODULES.md"

[[ -f "$ROOT_DIR/lib/firewall_policy.py" ]]
[[ -f "$ROOT_DIR/tests/test_firewall_policy.py" ]]
grep -q 'def validate_policy' "$ROOT_DIR/lib/firewall_policy.py"
grep -q 'def render_nftables' "$ROOT_DIR/lib/firewall_policy.py"
grep -q 'GENERATED FILE: NOT APPLIED' "$ROOT_DIR/lib/firewall_policy.py"

[[ -f "$ROOT_DIR/lib/firewall_zones.py" ]]
[[ -f "$ROOT_DIR/tests/test_firewall_zones.py" ]]
grep -q 'def validate_zones' "$ROOT_DIR/lib/firewall_zones.py"
grep -q 'def render_zones' "$ROOT_DIR/lib/firewall_zones.py"
grep -q 'chain zone_forward' "$ROOT_DIR/lib/firewall_zones.py"
grep -q 'default deny' "$ROOT_DIR/lib/firewall_zones.py"

[[ -f "$ROOT_DIR/lib/firewall_zones_preflight.py" ]]
[[ -f "$ROOT_DIR/tests/test_firewall_zones_preflight.py" ]]
grep -q 'def inspect_zone_environment' "$ROOT_DIR/lib/firewall_zones_preflight.py"
grep -q 'nft", "-j", "list", "ruleset' "$ROOT_DIR/lib/firewall_zones_preflight.py"
grep -q '"mutated": False' "$ROOT_DIR/lib/firewall_zones_preflight.py"


[[ -f "$ROOT_DIR/lib/firewall_zones_dry_run.py" ]]
[[ -f "$ROOT_DIR/tests/test_firewall_zones_dry_run.py" ]]
grep -q 'def build_zone_dry_run' "$ROOT_DIR/lib/firewall_zones_dry_run.py"
grep -q 'objects_modified_by_this_dry_run' "$ROOT_DIR/lib/firewall_zones_dry_run.py"
grep -q 'nft", "-j", "list", "ruleset' "$ROOT_DIR/lib/firewall_zones_dry_run.py" || grep -q 'inspect_zone_environment' "$ROOT_DIR/lib/firewall_zones_dry_run.py"
grep -q 'test_rollback_is_noop_because_dry_run_does_not_mutate' "$ROOT_DIR/tests/test_firewall_zones_dry_run.py"

[[ -f "$ROOT_DIR/docs/FIREWALL_TRANSACTION_MODEL.md" ]]
grep -q 'FAILED_LOCKED' "$ROOT_DIR/docs/FIREWALL_TRANSACTION_MODEL.md"
grep -q 'nové nezávislé spojení' "$ROOT_DIR/docs/FIREWALL_TRANSACTION_MODEL.md"
grep -q 'flush ruleset' "$ROOT_DIR/docs/FIREWALL_TRANSACTION_MODEL.md"
grep -q 'FIREWALL_TRANSACTION_MODEL.md' "$ROOT_DIR/README.md"

[[ -f "$ROOT_DIR/lib/firewall_zones_ownership.py" ]]
[[ -f "$ROOT_DIR/tests/test_firewall_zones_ownership.py" ]]
grep -q 'def inspect_table_ownership' "$ROOT_DIR/lib/firewall_zones_ownership.py"
grep -q 'application_allowed' "$ROOT_DIR/lib/firewall_zones_ownership.py"
grep -q 'inspect_ruleset_ownership' "$ROOT_DIR/lib/firewall_zones_preflight.py"

[[ -f "$ROOT_DIR/systemd/router-control-firewall-watchdog.service" ]]
[[ -f "$ROOT_DIR/systemd/router-control-firewall-watchdog.timer" ]]
grep -q 'Type=oneshot' "$ROOT_DIR/systemd/router-control-firewall-watchdog.service"
grep -q 'CapabilityBoundingSet=' "$ROOT_DIR/systemd/router-control-firewall-watchdog.service"
grep -q 'NoNewPrivileges=yes' "$ROOT_DIR/systemd/router-control-firewall-watchdog.service"
grep -q 'OnUnitActiveSec=10s' "$ROOT_DIR/systemd/router-control-firewall-watchdog.timer"
grep -q 'ROLLBACK_REQUIRED' "$ROOT_DIR/lib/firewall_watchdog_check.py"

[[ -f "$ROOT_DIR/lib/firewall_transaction.py" ]]
[[ -f "$ROOT_DIR/tests/test_firewall_transaction.py" ]]
grep -q 'def prepare_firewall_transaction' "$ROOT_DIR/lib/firewall_transaction.py"
grep -q 'application_allowed' "$ROOT_DIR/lib/firewall_transaction.py"
grep -q 'watchdog_rollback_worker_not_implemented' "$ROOT_DIR/lib/firewall_transaction.py"
grep -q 'def verify_prepared_transaction_live_state' "$ROOT_DIR/lib/firewall_transaction.py"
grep -q 'test_live_capture_matches_prepared_snapshot' "$ROOT_DIR/tests/test_firewall_transaction.py"
grep -q 'post_apply_proof' "$ROOT_DIR/lib/firewall_transaction.py"

 
[[ -f "$ROOT_DIR/lib/firewall_zones_fingerprint.py" ]]
[[ -f "$ROOT_DIR/tests/test_firewall_zones_fingerprint.py" ]]
grep -q 'def fingerprint_owned_table' "$ROOT_DIR/lib/firewall_zones_fingerprint.py"
grep -q 'def capture_owned_table_fingerprint' "$ROOT_DIR/lib/firewall_zones_fingerprint.py"
[[ -f "$ROOT_DIR/tests/test_firewall_zones_fingerprint_capture.py" ]]
grep -q 'nft", "-j", "list", "ruleset' "$ROOT_DIR/tests/test_firewall_zones_fingerprint_capture.py"
grep -q 'FirewallFingerprintError' "$ROOT_DIR/tests/test_firewall_zones_fingerprint.py"
[[ -f "$ROOT_DIR/docs/FIREWALL_ROLLBACK_WORKER_CONTRACT.md" ]]

[[ -f "$ROOT_DIR/lib/firewall_transaction_lock.py" ]]
[[ -f "$ROOT_DIR/tests/test_firewall_transaction_lock.py" ]]
[[ -f "$ROOT_DIR/docs/FIREWALL_TRANSACTION_LOCK.md" ]]
grep -q 'def firewall_transaction_lock' "$ROOT_DIR/lib/firewall_transaction_lock.py"
grep -q 'LOCK_EX | fcntl.LOCK_NB' "$ROOT_DIR/lib/firewall_transaction_lock.py"
grep -q 'test_second_process_observes_contention' "$ROOT_DIR/tests/test_firewall_transaction_lock.py"
grep -q 'integrated into transaction preparation' "$ROOT_DIR/docs/FIREWALL_TRANSACTION_LOCK.md"

grep -q 'with firewall_transaction_lock' "$ROOT_DIR/lib/firewall_transaction.py"
grep -q 'test_prepare_refuses_to_write_when_transaction_lock_is_held' "$ROOT_DIR/tests/test_firewall_transaction.py"
grep -q 'test_live_verification_refuses_to_capture_when_transaction_lock_is_held' "$ROOT_DIR/tests/test_firewall_transaction.py"
grep -q '## Current integration' "$ROOT_DIR/docs/FIREWALL_TRANSACTION_LOCK.md"

[[ -f "$ROOT_DIR/lib/firewall_transaction_lock.py" ]]
grep -q 'with firewall_transaction_lock(directory, expected_uid=expected_uid)' "$ROOT_DIR/lib/firewall_watchdog_store.py"
grep -q '_update_watchdog_journal_with_transaction_lock_held' "$ROOT_DIR/lib/firewall_watchdog_store.py"
grep -q 'transaction_lock_unavailable' "$ROOT_DIR/lib/firewall_watchdog_check.py"
grep -q 'test_transition_refuses_when_transaction_lock_is_held_before_journal_lock' "$ROOT_DIR/tests/test_firewall_watchdog_store.py"
grep -q 'test_checker_refuses_to_evaluate_while_transaction_lock_is_held' "$ROOT_DIR/tests/test_firewall_watchdog_check.py"


[[ -f "$ROOT_DIR/lib/firewall_zones_restore.py" ]]
[[ -f "$ROOT_DIR/tests/test_firewall_zones_restore.py" ]]
grep -q "def canonicalize_restorable_snapshot" "$ROOT_DIR/lib/firewall_zones_restore.py"
grep -q "Unknown" "$ROOT_DIR/tests/test_firewall_zones_restore.py" || grep -q "unknown_object_type_is_rejected" "$ROOT_DIR/tests/test_firewall_zones_restore.py"
[[ -f "$ROOT_DIR/lib/firewall_rollback_plan.py" ]]
[[ -f "$ROOT_DIR/tests/test_firewall_rollback_plan.py" ]]
[[ -f "$ROOT_DIR/docs/FIREWALL_ROLLBACK_PLANNER.md" ]]
grep -q "lib/firewall_zones_restore.py" "$ROOT_DIR/docs/FIREWALL_ROLLBACK_PLANNER.md"
grep -q "emit nftables commands" "$ROOT_DIR/docs/FIREWALL_ROLLBACK_PLANNER.md"
grep -q 'def build_firewall_rollback_plan' "$ROOT_DIR/lib/firewall_rollback_plan.py"
grep -q 'def validate_firewall_snapshot' "$ROOT_DIR/lib/firewall_zones_snapshot.py"
grep -q 'validate_firewall_snapshot(snapshot)' "$ROOT_DIR/lib/firewall_rollback_plan.py"
grep -q 'application_allowed' "$ROOT_DIR/lib/firewall_rollback_plan.py"
grep -q 'Obnova dříve existující tabulky' "$ROOT_DIR/lib/firewall_rollback_plan.py"

[[ -f "$ROOT_DIR/docs/ROADMAP.md" ]]
grep -q "0.8.x – monitoring, zálohování a údržba" "$ROOT_DIR/docs/ROADMAP.md"
grep -q "Bezpečný aktualizátor router-control" "$ROOT_DIR/docs/ROADMAP.md"
grep -q "fail2ban jako základní podporovaná ochrana" "$ROOT_DIR/docs/ROADMAP.md"
grep -q "CrowdSec jako pozdější volitelný doplněk" "$ROOT_DIR/docs/ROADMAP.md"
grep -q "Správa volitelných modulů" "$ROOT_DIR/docs/ROADMAP.md"
[[ -f "$ROOT_DIR/docs/UPDATE_SECURITY_MODEL.md" ]]
grep -q "Release manifest musí být kryptograficky podepsán" "$ROOT_DIR/docs/UPDATE_SECURITY_MODEL.md"
grep -q "automatická instalace" "$ROOT_DIR/docs/UPDATE_SECURITY_MODEL.md"

[[ -f "$ROOT_DIR/docs/SECURITY_TESTING.md" ]]
grep -q 'Rules of Engagement' "$ROOT_DIR/docs/SECURITY_TESTING.md"
grep -q 'Plný penetrační test v laboratoři' "$ROOT_DIR/docs/SECURITY_TESTING.md"
grep -qi 'akceptační brána před 1.0' "$ROOT_DIR/docs/SECURITY_TESTING.md"

[[ -f "$ROOT_DIR/lib/firewall_rollback_ipc_service.py" ]]
[[ -f "$ROOT_DIR/tests/test_firewall_rollback_ipc_service.py" ]]
[[ -f "$ROOT_DIR/systemd/router-control-firewall-rollback-ipc.socket" ]]
[[ -f "$ROOT_DIR/systemd/router-control-firewall-rollback-ipc.service" ]]
grep -q 'acquire_systemd_unix_listener' "$ROOT_DIR/lib/firewall_rollback_ipc_service.py"
grep -q 'firewall-snapshots' "$ROOT_DIR/lib/firewall_rollback_ipc_service.py"
grep -q 'ReadWritePaths=/var/lib/router-control/firewall-watchdog' "$ROOT_DIR/systemd/router-control-firewall-rollback-ipc.service"
grep -q 'FileDescriptorName=rollback' "$ROOT_DIR/systemd/router-control-firewall-rollback-ipc.socket"
grep -q 'Service=router-control-firewall-rollback-ipc.service' "$ROOT_DIR/systemd/router-control-firewall-rollback-ipc.socket"
grep -q 'ConditionPathIsDirectory=/var/lib/router-control/firewall-snapshots' "$ROOT_DIR/systemd/router-control-firewall-rollback-ipc.service"
grep -q 'ConditionPathIsDirectory=/var/lib/router-control/firewall-watchdog' "$ROOT_DIR/systemd/router-control-firewall-rollback-ipc.service"
grep -q 'CapabilityBoundingSet=CAP_NET_ADMIN' "$ROOT_DIR/systemd/router-control-firewall-rollback-ipc.service"
grep -q 'NoNewPrivileges=yes' "$ROOT_DIR/systemd/router-control-firewall-rollback-ipc.service"

[[ -f "$ROOT_DIR/tmpfiles.d/router-control.conf" ]]
grep -q '^d /var/lib/router-control 0700 root root -$' "$ROOT_DIR/tmpfiles.d/router-control.conf"
grep -q '^d /var/lib/router-control/firewall-snapshots 0700 root root -$' "$ROOT_DIR/tmpfiles.d/router-control.conf"
grep -q '^d /var/lib/router-control/firewall-watchdog 0700 root root -$' "$ROOT_DIR/tmpfiles.d/router-control.conf"

echo "Statické testy router-control: OK"
