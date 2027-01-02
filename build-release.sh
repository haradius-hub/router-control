#!/usr/bin/env bash
set -Eeuo pipefail
ROOT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
VERSION="$(cat "$ROOT_DIR/VERSION")"
PACKAGE="router-control-v$VERSION"
OUTPUT_DIR="${1:-$ROOT_DIR/dist}"
SOURCE_DATE_EPOCH="${SOURCE_DATE_EPOCH:-0}"

for item in LICENSE AUTHORS.md THIRD_PARTY_NOTICES.md router-menu config/router.conf lib/validation.sh lib/access_control.py lib/user_management.py lib/privileged_broker.py lib/privileged_broker_server.py lib/privileged_broker_client.py lib/broker_readonly.py lib/preflight.py lib/firewall_preflight.py lib/firewall_policy.py lib/firewall_zones.py lib/firewall_zones_preflight.py lib/firewall_zones_ownership.py lib/firewall_zones_fingerprint.py lib/firewall_zones_snapshot.py lib/firewall_watchdog.py lib/firewall_watchdog_store.py lib/firewall_watchdog_check.py lib/firewall_transaction.py lib/firewall_transaction_lock.py lib/firewall_zones_dry_run.py lib/firewall_rollback_plan.py lib/firewall_rollback_preflight.py lib/firewall_rollback_progress.py lib/firewall_rollback_worker.py lib/firewall_rollback_ipc.py lib/firewall_rollback_ipc_service.py lib/firewall_rollback_supervisor.py lib/firewall_nft_batch_check.py lib/firewall_zones_restore.py lib/extra_module_config.py lib/extra_module_guard.py config/extra-modules.sha256 lib/easter_eggs.py docs/EASTER_EGGS.md docs/MODULE_TRUST_SECURITY.md docs/DEVELOPING_MODULES.md docs/FIREWALL_TRANSACTION_MODEL.md docs/FIREWALL_WATCHDOG_MODEL.md docs/FIREWALL_ROLLBACK_WORKER_CONTRACT.md docs/FIREWALL_ROLLBACK_ISOLATION_DESIGN.md docs/FIREWALL_ROLLBACK_IPC_SERVICE_CONTRACT.md docs/FIREWALL_TRANSACTION_LOCK.md docs/UPDATE_SECURITY_MODEL.md docs/ROADMAP.md lib/monitoring_exporter.py lib/ip_validation.py lib/network_config.py lib/network_preflight.py lib/ppp_secrets.py lib/ppp_peer.py lib/ppp_preflight.py lib/ppp_runtime.py lib/vlan_runtime.py modules scripts/hardware-smoke-test.sh systemd/router-control-broker.service systemd/router-control-firewall-watchdog.service systemd/router-control-firewall-watchdog.timer systemd/router-control-firewall-rollback-ipc.socket systemd/router-control-firewall-rollback-ipc.service tmpfiles.d/router-control.conf tests/test-static.sh tests/test_access_control.py tests/test_user_management.py tests/test_privileged_broker.py tests/test_privileged_broker_server.py tests/test_privileged_broker_client.py tests/test_broker_readonly.py tests/test_preflight.py tests/test_firewall_preflight.py tests/test_firewall_policy.py tests/test_firewall_zones.py tests/test_firewall_zones_preflight.py tests/test_firewall_zones_ownership.py tests/test_firewall_zones_fingerprint.py tests/test_firewall_zones_fingerprint_capture.py tests/test_firewall_zones_snapshot.py tests/test_firewall_watchdog.py tests/test_firewall_watchdog_store.py tests/test_firewall_watchdog_check.py tests/test_firewall_transaction.py tests/test_firewall_transaction_lock.py tests/test_firewall_zones_dry_run.py tests/test_firewall_rollback_plan.py tests/test_firewall_rollback_preflight.py tests/test_firewall_rollback_progress.py tests/test_firewall_rollback_worker.py tests/test_firewall_rollback_ipc.py tests/test_firewall_rollback_ipc_service.py tests/test_firewall_rollback_supervisor.py tests/test_firewall_nft_batch_check.py tests/test_firewall_zones_restore.py tests/test_extra_module_config.py tests/test_extra_module_guard.py tests/test_easter_eggs.py tests/test_monitoring_exporter.py tests/test_ip_validation.py tests/test_network_config.py tests/test_network_preflight.py tests/test_ppp_secrets.py tests/test_ppp_peer.py tests/test_ppp_preflight.py tests/test_ppp_runtime.py tests/test_vlan_runtime.py; do
    [[ -e "$ROOT_DIR/$item" ]] || { echo "Chybí povinná položka: $item" >&2; exit 1; }
done
for cmd in bash tar gzip sha256sum python3; do
    command -v "$cmd" >/dev/null || { echo "Chybí příkaz: $cmd" >&2; exit 1; }
done

echo "[1/5] Kontrola syntaxe Bash..."
while IFS= read -r -d '' file; do bash -n "$file"; done < <(
    find "$ROOT_DIR" -type f \( -name '*.sh' -o -name router-menu \) \
        -not -path '*/.git/*' -not -path '*/dist/*' -print0
)

echo "[2/5] Statické testy..."
bash "$ROOT_DIR/tests/test-static.sh"

echo "[3/5] Python unit testy IPv4/IPv6..."
(
    cd "$ROOT_DIR"
    python3 -m unittest discover -s tests -p 'test_*.py' -v
)

mkdir -p "$OUTPUT_DIR"
TMP_DIR="$(mktemp -d)"
trap 'rm -rf -- "$TMP_DIR"' EXIT
STAGE="$TMP_DIR/$PACKAGE"
mkdir -p "$STAGE"
cp -a "$ROOT_DIR/." "$STAGE/"
rm -rf "$STAGE/.git" "$STAGE/dist"
find "$STAGE" -type f \( -name '*.bak*' -o -name '*~' -o -name '*.swp' -o -name '*.pyc' \) -delete
find "$STAGE" -type d \( -name '__pycache__' -o -name '.pytest_cache' \) -prune -exec rm -rf {} +

echo "[4/5] Vytváření reprodukovatelného archivu..."
tar --sort=name --mtime="@$SOURCE_DATE_EPOCH" --owner=0 --group=0 --numeric-owner \
    -cf "$TMP_DIR/$PACKAGE.tar" -C "$TMP_DIR" "$PACKAGE"
gzip -n -9 "$TMP_DIR/$PACKAGE.tar"
mv "$TMP_DIR/$PACKAGE.tar.gz" "$OUTPUT_DIR/$PACKAGE.tar.gz"
chmod 644 "$OUTPUT_DIR/$PACKAGE.tar.gz"
(cd "$OUTPUT_DIR" && sha256sum "$PACKAGE.tar.gz" > "$PACKAGE.tar.gz.sha256")

echo "[5/5] Ověření archivu..."
tar -tzf "$OUTPUT_DIR/$PACKAGE.tar.gz" > "$TMP_DIR/archive.list"
for required in \
    "$PACKAGE/systemd/router-control-firewall-rollback-ipc.socket" \
    "$PACKAGE/systemd/router-control-firewall-rollback-ipc.service" \
    "$PACKAGE/lib/firewall_rollback_ipc_service.py"; do
    grep -Fxq "$required" "$TMP_DIR/archive.list" || {
        echo "V archivu chybí povinná položka: $required" >&2
        exit 1
    }
done
(cd "$OUTPUT_DIR" && sha256sum -c "$PACKAGE.tar.gz.sha256")
echo "Hotovo: $OUTPUT_DIR/$PACKAGE.tar.gz"
