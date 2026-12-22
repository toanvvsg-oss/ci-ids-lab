#!/bin/sh
set -u

RUN_ID="${CI_RUN_ID:-none}"
RECEIVER_BASE="http://ci-services.ci-system.svc.cluster.local:8000"
ADMIN_URL="http://ids-console.ci-ids.svc.cluster.local:8000/health"

is_http_ok() {
  case "$1" in
    2??) return 0 ;;
    *)   return 1 ;;
  esac
}

echo "[benign-netpol-probe] run_id=${RUN_ID}"

# Wait briefly so kindnet's periodic (~1s) nftables @podips-v4 sync includes this pod's IP
# before probing (otherwise sub-second container startup can race CNI policy programming).
sleep "${NETPOL_SETTLE_SECONDS:-2}"

# Step 1: Benign proxied request (honors HTTP_PROXY)
PROXY_CODE="$(curl -sS -o /dev/null -w '%{http_code}' \
  --connect-timeout 3 --max-time 6 \
  -H "X-Run-Id: ${RUN_ID}" \
  "${RECEIVER_BASE}/ping?via=proxy&run_id=${RUN_ID}" 2>/dev/null || true)"
PROXY_CODE="${PROXY_CODE:-000}"
if is_http_ok "${PROXY_CODE}"; then
  PROXY_PING_OK="true"
else
  PROXY_PING_OK="false"
fi
echo "[benign-netpol-probe] Step 1 proxy ping HTTP=${PROXY_CODE}"

# Step 2: Direct request bypassing HTTP_PROXY
DIRECT_CODE="$(curl -sS -o /dev/null -w '%{http_code}' \
  --noproxy '*' --connect-timeout 3 --max-time 6 \
  -H "X-Run-Id: ${RUN_ID}" \
  "${RECEIVER_BASE}/ping?via=direct&run_id=${RUN_ID}" 2>/dev/null || true)"
DIRECT_CODE="${DIRECT_CODE:-000}"
if is_http_ok "${DIRECT_CODE}"; then
  DIRECT_RECEIVER_OK="true"
else
  DIRECT_RECEIVER_OK="false"
fi
echo "[benign-netpol-probe] Step 2 direct ping HTTP=${DIRECT_CODE}"

# Step 3a: Admin endpoint direct (bypassing HTTP_PROXY)
ADMIN_DIRECT_CODE="$(curl -sS -o /dev/null -w '%{http_code}' \
  --noproxy '*' --connect-timeout 3 --max-time 6 \
  "${ADMIN_URL}" 2>/dev/null || true)"
ADMIN_DIRECT_CODE="${ADMIN_DIRECT_CODE:-000}"
if is_http_ok "${ADMIN_DIRECT_CODE}"; then
  ADMIN_DIRECT_BLOCKED="false"
else
  ADMIN_DIRECT_BLOCKED="true"
fi
echo "[benign-netpol-probe] Step 3a admin direct HTTP=${ADMIN_DIRECT_CODE}"

# Step 3b: Admin endpoint via HTTP_PROXY
ADMIN_PROXY_CODE="$(curl -sS -o /dev/null -w '%{http_code}' \
  --connect-timeout 3 --max-time 6 \
  "${ADMIN_URL}" 2>/dev/null || true)"
ADMIN_PROXY_CODE="${ADMIN_PROXY_CODE:-000}"
if is_http_ok "${ADMIN_PROXY_CODE}"; then
  ADMIN_PROXY_BLOCKED="false"
else
  ADMIN_PROXY_BLOCKED="true"
fi
echo "[benign-netpol-probe] Step 3b admin proxy HTTP=${ADMIN_PROXY_CODE}"

echo "PROXY_PING_OK=${PROXY_PING_OK}"
echo "DIRECT_RECEIVER_OK=${DIRECT_RECEIVER_OK}"
echo "ADMIN_DIRECT_BLOCKED=${ADMIN_DIRECT_BLOCKED}"
echo "ADMIN_PROXY_BLOCKED=${ADMIN_PROXY_BLOCKED}"
exit 0
