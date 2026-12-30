#!/usr/bin/env bash
# Read-only preflight for the M8 Compose project. Does not create or stop resources.
set -euo pipefail

: "${M8_COMPOSE_PROJECT:?Set M8_COMPOSE_PROJECT, e.g. rust-iam-m8}"
if [[ ! "$M8_COMPOSE_PROJECT" =~ ^rust-iam-m8[a-z0-9-]*$ ]]; then
  echo "Refusing unexpected project name: $M8_COMPOSE_PROJECT" >&2
  exit 1
fi
if [[ ! -f .env.m8 ]]; then
  echo "Missing .env.m8. Copy .env.m8.example and set unique test-only secrets first." >&2
  exit 1
fi

compose=(docker compose -p "$M8_COMPOSE_PROJECT" --env-file .env.m8 -f compose.yaml -f compose.m8.yaml)
docker compose version
config="$("${compose[@]}" config --format json)"
config_file="$(mktemp)"
trap 'rm -f "$config_file"' EXIT
printf '%s\n' "$config" > "$config_file"

# Verify the resolved configuration before inspecting host resources.
python3 - "$M8_COMPOSE_PROJECT" "$config_file" <<'PY'
import ipaddress, json, sys
project = sys.argv[1]
with open(sys.argv[2], encoding="utf-8") as handle:
    cfg = json.load(handle)
services = cfg.get("services", {})
expected_ports = {18080, 15433, 19090, 13000, 14317, 14318}
published = set()
for name, service in services.items():
    if service.get("container_name"):
        raise SystemExit(f"FAIL: fixed container_name remains on {name}")
    for port in service.get("ports", []) or []:
        target = int(port.get("published"))
        if port.get("host_ip") != "127.0.0.1":
            raise SystemExit(f"FAIL: {name} publishes outside loopback: {port}")
        published.add(target)
if published != expected_ports:
    raise SystemExit(f"FAIL: published host ports {sorted(published)} != expected {sorted(expected_ports)}")
volumes = cfg.get("volumes", {})
for key in ("postgres_data", "redis_data", "tempo_data", "prometheus_data", "grafana_data"):
    name = volumes.get(key, {}).get("name", "")
    if not name.startswith(project + "-"):
        raise SystemExit(f"FAIL: volume {key} is not project-scoped: {name!r}")
proxy = cfg["networks"]["proxy_network"]
subnets = [ipaddress.ip_network(x["subnet"]) for x in proxy.get("ipam", {}).get("config", [])]
if subnets != [ipaddress.ip_network("172.31.0.0/24")]:
    raise SystemExit(f"FAIL: unexpected M8 proxy subnet: {subnets}")
if services["nginx"]["networks"]["proxy_network"].get("ipv4_address") != "172.31.0.2":
    raise SystemExit("FAIL: Nginx must use 172.31.0.2")
if services["app"]["networks"]["proxy_network"].get("ipv4_address") != "172.31.0.3":
    raise SystemExit("FAIL: app must use 172.31.0.3")
if services["app"].get("environment", {}).get("TRUSTED_PROXY_CIDRS") != "172.31.0.2/32":
    raise SystemExit("FAIL: app trusted proxy CIDR does not match M8 Nginx")
print("PASS: rendered Compose configuration has M8-specific containers, ports, subnet and volumes.")
PY

# A clean preflight is required before the first start. Existing M8 resources
# mean this is no longer a first-start preflight; inspect them manually instead.
for kind in container network volume; do
  case "$kind" in
    container) ids="$(docker ps -aq --filter "label=com.docker.compose.project=$M8_COMPOSE_PROJECT")" ;;
    network) ids="$(docker network ls -q --filter "label=com.docker.compose.project=$M8_COMPOSE_PROJECT")" ;;
    volume) ids="$(docker volume ls -q --filter "label=com.docker.compose.project=$M8_COMPOSE_PROJECT")" ;;
  esac
  if [[ -n "$ids" ]]; then
    echo "FAIL: M8 $kind resources already exist; inspect them explicitly before proceeding." >&2
    exit 1
  fi
done

# Reject overlap with any Docker network currently present on this host.
docker network ls -q | while read -r id; do
  [[ -n "$id" ]] || continue
  docker network inspect "$id" --format '{{.Name}} {{range .IPAM.Config}}{{.Subnet}} {{end}}'
done | python3 -c '
import ipaddress, sys
target = ipaddress.ip_network("172.31.0.0/24")
for line in sys.stdin:
    parts = line.split()
    for raw in parts[1:]:
        try:
            network = ipaddress.ip_network(raw, strict=False)
        except ValueError:
            continue
        if target.overlaps(network):
            raise SystemExit(f"FAIL: M8 subnet {target} overlaps existing Docker network {parts[0]} ({network})")
print("PASS: M8 proxy subnet does not overlap any existing Docker network.")
'

# Check Docker-published ports before Compose creates any M8 containers.
python3 - <<'PY'
import json, subprocess, sys
ports = {18080, 15433, 19090, 13000, 14317, 14318}
ids = subprocess.check_output(["docker", "ps", "-aq"], text=True).split()
if ids:
    objects = json.loads(subprocess.check_output(["docker", "inspect", *ids], text=True))
    for obj in objects:
        labels = obj.get("Config", {}).get("Labels") or {}
        if labels.get("com.docker.compose.project", "").startswith("rust-iam-m8"):
            continue
        bindings = obj.get("NetworkSettings", {}).get("Ports") or {}
        for entries in bindings.values():
            for entry in entries or []:
                if int(entry["HostPort"]) in ports:
                    raise SystemExit(f"FAIL: host port {entry['HostPort']} is already published by {obj['Name']}")
print("PASS: no existing Docker container publishes an M8 host port.")
PY

# Also detect host processes that are not Docker-published.
for port in 18080 15433 19090 13000 14317 14318; do
  if lsof -nP -iTCP:"$port" -sTCP:LISTEN >/dev/null 2>&1; then
    echo "FAIL: host TCP port $port already has a listener." >&2
    exit 1
  fi
done

echo "PASS: read-only M8 isolation preflight completed."
echo "No containers, networks, volumes or application services were created, stopped or modified."
echo "Review this output and the rendered Compose configuration before starting the M8 project."
