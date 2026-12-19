#!/usr/bin/env bash
set -euo pipefail

if [[ "$#" != 3 ]]; then
    echo "Usage: bash deployment/setup_monitor.sh INTERFACE JAVA_HOME CIC_PROJECT" >&2
    exit 2
fi
if (( EUID == 0 )); then
    echo "Run setup as the regular monitor account." >&2
    exit 1
fi

root="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)"
interface=$1
java_home="$(realpath -e -- "$2")"
cic_project="$(realpath -e -- "$3")"
monitor_user="$(id -un)"
monitor_group="$(id -gn)"

for path in "$root" "$java_home" "$cic_project"; do
    [[ "$path" =~ ^/[a-zA-Z0-9_./-]+$ ]] || { echo "Unsupported path: $path" >&2; exit 1; }
done
[[ "$interface" =~ ^[a-zA-Z0-9_.:-]+$ ]]
[[ "$monitor_user" =~ ^[a-zA-Z0-9_.-]+$ && "$monitor_group" =~ ^[a-zA-Z0-9_.-]+$ ]]
ip link show dev "$interface" >/dev/null
test -x /usr/bin/tcpdump
test -x /usr/bin/python3
test -x "$java_home/bin/java"
test -f "$cic_project/build/install/CICFlowMeter/lib/CICFlowMeter-4.0.jar"
native_library="$cic_project/jnetpcap/linux/jnetpcap-1.4.r1425/libjnetpcap.so"
test -f "$native_library"
if ! native_dependencies="$(ldd "$native_library")" || [[ "$native_dependencies" == *"not found"* ]]; then
    echo "Unresolved jNetPcap libraries. Install libpcap-dev and check ldd $native_library." >&2
    exit 1
fi
"$java_home/bin/java" -version
/usr/bin/python3 "$root/deployment/export_java_flows.py" --help >/dev/null

mkdir -p "$root/live" "$root/captures" "$root/java-export-state" "$root/deployment/generated"
# Preserve the first installation cutoff when regenerating unit files.
cutoff_file="$root/java-export-state/start-time"
if [[ ! -e "$cutoff_file" ]]; then
    date +%Y%m%d-%H%M%S > "$cutoff_file"
fi
start_time="$(cat -- "$cutoff_file")"
[[ "$start_time" =~ ^[0-9]{8}-[0-9]{6}$ ]]

for unit in ai-lab-capture ai-flow-monitor; do
    sed -e "s|@ROOT@|$root|g" -e "s|@USER@|$monitor_user|g" \
        -e "s|@GROUP@|$monitor_group|g" -e "s|@INTERFACE@|$interface|g" \
        -e "s|@JAVA_HOME@|$java_home|g" -e "s|@CIC_PROJECT@|$cic_project|g" \
        -e "s|@START_TIME@|$start_time|g" "$root/deployment/$unit.service.in" \
        > "$root/deployment/generated/$unit.service"
done

systemd-analyze verify "$root/deployment/generated/ai-lab-capture.service" \
    "$root/deployment/generated/ai-flow-monitor.service"
printf 'Verified service files in %s/deployment/generated\n' "$root"
echo "Install both generated units as administrator, then enable and start ai-flow-monitor.service."
