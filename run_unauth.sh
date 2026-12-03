#!/usr/bin/env bash
#
# run_unauth.sh — full UNAUTHENTICATED aggressive scan with AUTO-CONFIRMED OOB.
#
#   ./run_unauth.sh <target-domain>        # default: cody.fluttercee.com
#
# AUTHORISED / in-scope targets only. Sends active injection + bypass + OOB
# traffic. No cookies → these auth-dependent probes self-skip:
#   • two-identity IDOR   • mass assignment       (they NEED a real session)
# Everything else runs unauthenticated, including what matters on a Next.js app:
#   • CVE-2025-29927 middleware bypass (every discovered 401/403 path)
#   • /_next/image SSRF   • web cache deception   • access-control bypass
#   • SSRF→OOB (AUTO-CONFIRMED here)   • OAuth redirect_uri   • CVEs / nuclei
#
# This is the "work automatically" piece: it starts interactsh, runs the scan,
# then CORRELATES the OOB interactions back to the exact probe tokens the scan
# injected — so a blind SSRF is confirmed for you, not left for you to eyeball.
#
set -euo pipefail

TARGET="${1:-cody.fluttercee.com}"
HERE="$(cd "$(dirname "$0")" && pwd)"
export PATH="$PATH:$HOME/go/bin"
PY="python3"; [ -x "$HERE/.venv/bin/python" ] && PY="$HERE/.venv/bin/python"

OOB_STDOUT="$(mktemp -t ish-out.XXXXXX)"      # registration log (holds the domain)
OOB_JSON="$(mktemp -t ish-json.XXXXXX)"       # interaction records (JSON lines)
OOB_URL=""; IPID=""
cleanup(){ [ -n "$IPID" ] && kill "$IPID" 2>/dev/null || true; rm -f "$OOB_STDOUT" "$OOB_JSON"; }
trap cleanup EXIT

# ── Start interactsh (optional) ──────────────────────────────────────────────
if command -v interactsh-client >/dev/null 2>&1; then
  echo "[*] starting interactsh-client (OOB listener)…"
  interactsh-client -json -o "$OOB_JSON" >"$OOB_STDOUT" 2>&1 &
  IPID=$!
  for _ in $(seq 1 30); do
    OOB_URL="$(grep -oE '[a-z0-9]+\.oast\.[a-z]+' "$OOB_STDOUT" | head -1 || true)"
    [ -n "$OOB_URL" ] && break
    sleep 0.5
  done
  [ -n "$OOB_URL" ] && echo "[+] OOB callback: https://$OOB_URL" \
                    || echo "[!] no OOB domain in time — running without OOB."
else
  echo "[!] interactsh-client not on PATH — running without OOB confirmation."
fi

CB_ARGS=(); [ -n "$OOB_URL" ] && CB_ARGS=(--ssrf-callback "https://$OOB_URL")

echo "[*] scanning $TARGET (unauthenticated, profile aggressive)…"
"$PY" "$HERE/bounty_recon.py" -t "$TARGET" \
  --profile aggressive \
  "${CB_ARGS[@]}" \
  --html --json --out-dir "$HERE/reports"

# ── Auto-confirm: match OOB hits to the tokens the scan injected ──────────────
if [ -n "$OOB_URL" ]; then
  echo
  echo "[*] waiting 20s for late OOB callbacks…"; sleep 20
  REPORT_JSON="$(ls -t "$HERE"/reports/*.json 2>/dev/null | grep -v nuclei | head -1 || true)"
  CONFIRMED=0
  if [ -n "$REPORT_JSON" ]; then
    # tokens the scan injected into OOB payloads (ssrf…, imgssrf…)
    TOKENS="$(grep -oE '(img)?ssrf[a-z0-9]{6,}' "$REPORT_JSON" | sort -u || true)"
    for tok in $TOKENS; do
      if grep -q "$tok" "$OOB_JSON" 2>/dev/null; then
        proto="$(grep "$tok" "$OOB_JSON" | grep -oE '"protocol":"[a-z]+"' | head -1 | cut -d'"' -f4)"
        echo "  🔴 CONFIRMED OOB SSRF — token '$tok' hit your listener (${proto:-http}). This is a REAL finding; chain it to 169.254.169.254."
        CONFIRMED=$((CONFIRMED+1))
      fi
    done
  fi
  if [ "$CONFIRMED" -eq 0 ]; then
    if grep -qiE '"protocol"' "$OOB_JSON" 2>/dev/null; then
      echo "  ⚠ OOB interactions arrived but none matched an injected token (could be late — recheck the listener):"
      grep -oE '"protocol":"[a-z]+","unique-id":"[a-z0-9]+"' "$OOB_JSON" | sed 's/^/     /' | head
    else
      echo "  ✓ No OOB callback fired — SSRF stays an Info lead (correct: unconfirmed = not a finding)."
    fi
  fi
fi

echo
echo "[*] done. reports in $HERE/reports/   (open the .html for the dashboard)"
