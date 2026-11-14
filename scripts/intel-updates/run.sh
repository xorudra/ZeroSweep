#!/bin/sh
# ZeroSweep CVE Phase 4 auto-update — run INSIDE the app container:
#   docker exec dsrclone sh /app/scripts/intel-updates/run.sh
#
# Downloads the three public feeds and loads them with the governed
# parsers (scripts/intel-updates/load-*.js):
#   - NVD 2.0 modified feed -> estate intel DB only (DATABASE_URL is
#     pointed at INTEL_DATABASE_URL for that one step)
#   - CISA KEV + FIRST EPSS -> estate intel DB AND the primary DB
# Every step is independent: a failed step logs FAIL and the run
# continues; the exit code is non-zero if any step failed. When
# INTEL_DATABASE_URL is unset the estate steps are SKIPPED with a log
# line (not a failure) and only the primary KEV/EPSS refresh runs.
#
# EPSS source note: epss.cyber.dss.unc.edu does not resolve from the
# estate host/container, so the canonical empiricalsecurity.com mirror
# is tried first (curl -fL — it answers 302 -> 200); unc.edu is the
# fallback.
set -u

WORK=/tmp/zs-intel-update
mkdir -p "$WORK"
FAILED=0
SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
API_DIR=${ZS_API_DIR:-/app/apps/api}
NODE="node --max-old-space-size=2048"

NVD_GZ=$WORK/nvdcve-2.0-modified.json.gz
KEV_JSON=$WORK/known_exploited_vulnerabilities.json
EPSS_GZ=$WORK/epss_scores-current.csv.gz

log() { echo "[$(date -u '+%Y-%m-%dT%H:%M:%SZ')] $*"; }

run_step() {
  name=$1
  shift
  log "STEP $name: start"
  if "$@"; then
    log "STEP $name: ok"
  else
    log "STEP $name: FAIL"
    FAILED=1
  fi
}

download_nvd() {
  curl -fsSL -o "$NVD_GZ" https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-modified.json.gz
}

download_kev() {
  curl -fsSL -o "$KEV_JSON" https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json
}

download_epss() {
  if curl -fL -o "$EPSS_GZ" https://epss.empiricalsecurity.com/epss_scores-current.csv.gz; then
    return 0
  fi
  log "EPSS: empiricalsecurity.com failed — falling back to epss.cyber.dss.unc.edu"
  curl -fL -o "$EPSS_GZ" https://epss.cyber.dss.unc.edu/epss_scores-current.csv.gz
}

load_modified_estate() {
  if [ -z "${INTEL_DATABASE_URL:-}" ]; then
    log "SKIP modified->estate: INTEL_DATABASE_URL is unset"
    return 0
  fi
  if [ ! -f "$NVD_GZ" ]; then
    log "modified feed file missing — its download step failed"
    return 1
  fi
  (cd "$API_DIR" && DATABASE_URL="$INTEL_DATABASE_URL" $NODE "$SCRIPT_DIR/load-modified.js" "$NVD_GZ")
}

load_kev_epss_estate() {
  if [ -z "${INTEL_DATABASE_URL:-}" ]; then
    log "SKIP kev+epss->estate: INTEL_DATABASE_URL is unset"
    return 0
  fi
  if [ ! -f "$KEV_JSON" ] || [ ! -f "$EPSS_GZ" ]; then
    log "KEV/EPSS file missing — a download step failed"
    return 1
  fi
  (cd "$API_DIR" && DATABASE_URL="$INTEL_DATABASE_URL" $NODE "$SCRIPT_DIR/load-kev-epss.js" "$KEV_JSON" "$EPSS_GZ")
}

load_kev_epss_primary() {
  if [ ! -f "$KEV_JSON" ] || [ ! -f "$EPSS_GZ" ]; then
    log "KEV/EPSS file missing — a download step failed"
    return 1
  fi
  # DATABASE_URL is the container's own — the primary database.
  (cd "$API_DIR" && $NODE "$SCRIPT_DIR/load-kev-epss.js" "$KEV_JSON" "$EPSS_GZ")
}

log "intel auto-update starting (workdir $WORK)"
run_step download-nvd download_nvd
run_step download-kev download_kev
run_step download-epss download_epss
run_step modified-to-estate load_modified_estate
run_step kev-epss-to-estate load_kev_epss_estate
run_step kev-epss-to-primary load_kev_epss_primary

if [ "$FAILED" -ne 0 ]; then
  log "intel auto-update finished WITH FAILURES"
  exit 1
fi
log "intel auto-update finished: all steps ok"
exit 0
