#!/bin/sh
set -eu

PORTS_FILE="${PORTS_FILE:-/mock/ports.json}"
SPECS_DIR="${SPECS_DIR:-/specs}"
ENV_DIR="${ENV_DIR:-/mock/environments}"
SEED_DIR="${SEED_DIR:-/mock/seed}"

spec_for_kind() {
  kind="$1"
  case "$kind" in
    snyk) echo "snyk-api.json" ;;
    semgrep) echo "semgrep-api.yaml" ;;
    corgea) echo "corgea-openapi.json" ;;
    aikido) echo "aikido-api.json" ;;
    blackduck) echo "blackduck-coverity-api.yaml" ;;
    socket) echo "socket-api.yaml" ;;
    tenable_vm) echo "Tenable_Vulnerability_Management_API.json" ;;
    probely) echo "probely-api.yaml" ;;
    detectify) echo "detectify-api.json" ;;
    stackhawk) echo "stackhawk-webhook.yaml" ;;
    wiz) echo "wiz-api.yaml" ;;
    cloudflare_waf) echo "cloudflare-waf-graphql.yaml" ;;
    barracuda_waas) echo "barracuda-waas-openapi.json" ;;
    wallarm) echo "wallarm-api.us.json" ;;
    tenable_asm) echo "Tenable_Attack_Surface_Management_API.json" ;;
    gitguardian) echo "gitguardian-api.json" ;;
    tenable_identity) echo "Tenable_Identity_Exposure_API.json" ;;
    github) echo "" ;;  # uses environment file, no spec
    *) return 1 ;;
  esac
}

if ! command -v mockoon-cli >/dev/null 2>&1; then
  echo "mockoon-cli not found in PATH" >&2
  exit 1
fi

pids=""
for kind in snyk semgrep corgea aikido blackduck socket tenable_vm probely detectify stackhawk wiz cloudflare_waf barracuda_waas wallarm tenable_asm gitguardian tenable_identity github; do
  port="$(node -e "const d=JSON.parse(require('fs').readFileSync('${PORTS_FILE}','utf8')); process.stdout.write(String(d['${kind}'] ?? ''))" 2>/dev/null || true)"
  if [ -z "$port" ]; then
    echo "skip ${kind}: no port in ${PORTS_FILE}" >&2
    continue
  fi
  env_path="${ENV_DIR}/${kind}.json"
  spec_path=""
  if [ -f "$env_path" ]; then
    data_path="$env_path"
    label="env ${env_path}"
  else
    spec="$(spec_for_kind "$kind")" || spec=""
    if [ -n "$spec" ]; then
      spec_path="${SPECS_DIR}/${spec}"
    fi
    if [ -n "$spec_path" ] && [ -f "$spec_path" ]; then
      data_path="$spec_path"
      label="spec ${spec}"
    elif [ -f "${ENV_DIR}/generic.json" ] && [ "$kind" != "snyk" ]; then
      data_path="${ENV_DIR}/generic.json"
      label="generic env"
    else
      echo "skip ${kind}: no environment or OpenAPI spec" >&2
      continue
    fi
  fi
  echo "starting mockoon ${kind} on :${port} (${label})"
  mockoon-cli start --data "$data_path" --port "$port" --hostname 0.0.0.0 &
  pids="$pids $!"
done

if [ -z "$pids" ]; then
  echo "error: no mockoon instances started — add ${ENV_DIR}/*.json or vendor specs under ${SPECS_DIR}/" >&2
  exit 1
fi

trap 'kill $pids 2>/dev/null || true' INT TERM
wait $pids
