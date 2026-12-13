#!/bin/sh
# Local USB-only ADB bootstrap. Stock network services are not started.
umask 077
# Keep regular logs in RAM; one small stage record per boot survives a failure.
exec >>/run/capsula-usb-boot.log 2>&1
stage() { printf '%s\n' "$1" >/userdata/capsula-local-v1/last-boot-stage; }
stage bootstrap
echo '=== USB BOOTSTRAP DIAGNOSTIC V2 RSA ==='
cat /proc/uptime
trap 'rc=$?; echo "USB bootstrap exit=$rc"' 0
set -eu
umask 077
B=/userdata/capsula-local-v1
R=/run/capsula-local
G=/sys/kernel/config/usb_gadget/capsula_local
P=/dev/usb-ffs/adb
case "${1:-start}" in
start)
    [ ! -e "$B/boot-disabled" ] || exit 0
    case "$(devinfo --platform)" in *Capsula-mini-4*) ;; *) echo 'Wrong platform' >&2; exit 1 ;; esac
    mkdir -p "$R"
    if [ -f "$R/adbd.pid" ] && kill -0 "$(cat "$R/adbd.pid")" 2>/dev/null; then
        [ "$(readlink "/proc/$(cat "$R/adbd.pid")/exe")" = "$B/bin/adbd" ] && exit 0
        echo 'Unexpected process in adbd.pid' >&2; exit 1
    fi
    modprobe libcomposite 2>/dev/null || true
    if ! mountpoint -q /sys/kernel/config; then mount -t configfs configfs /sys/kernel/config; fi
    # Refuse to take a controller from another gadget.
    for existing in /sys/kernel/config/usb_gadget/*/UDC; do
        [ -f "$existing" ] || continue
        [ "$existing" = "$G/UDC" ] || {
            [ -z "$(cat "$existing")" ] || { echo 'UDC already owned' >&2; exit 1; }
        }
    done
    mkdir -p "$G"
    echo 0x2207 >"$G/idVendor"
    echo 0x0006 >"$G/idProduct"
    mkdir -p "$G/strings/0x409" "$G/configs/c.1/strings/0x409" "$G/functions/ffs.adb"
    echo 'LOCAL-CAPSULA-MINI4' >"$G/strings/0x409/serialnumber"
    echo 'Local Capsula' >"$G/strings/0x409/manufacturer"
    echo 'Mini4 USB terminal' >"$G/strings/0x409/product"
    echo 'ADB USB only' >"$G/configs/c.1/strings/0x409/configuration"
    echo 500 >"$G/configs/c.1/MaxPower"
    [ -L "$G/configs/c.1/ffs.adb" ] || ln -s "$G/functions/ffs.adb" "$G/configs/c.1/ffs.adb"
    mkdir -p "$P"
    mountpoint -q "$P" || mount -t functionfs adb "$P"
    # TCP support is unreachable in this build; no network ADB fallback.
    unset service_adb_tcp_port
    "$B/bin/adbd" >/dev/null 2>&1 &
    pid=$!; echo "$pid" >"$R/adbd.pid"
    sleep 1
    kill -0 "$pid" || { echo 'adbd failed; see /userdata/capsula-local-v1/adbd-diag.log' >&2; exit 1; }
    n=0
    while [ ! -e "$P/ep1" ] || [ ! -e "$P/ep2" ]; do
        kill -0 "$pid" && [ "$n" -lt 8 ] || { echo 'FunctionFS endpoints unavailable'; exit 1; }
        sleep 1
        n=$((n+1))
    done
    echo 'FunctionFS bulk endpoints ready'
    stage endpoints-ready
    count=0; controller=''
    for udc in /sys/class/udc/*; do
        [ -e "$udc" ] || continue
        count=$((count+1)); controller=${udc##*/}
    done
    [ "$count" -eq 1 ] || { kill "$pid"; echo 'Expected one UDC' >&2; exit 1; }
    echo "$controller" >"$G/UDC"
    stage usb-bound
    ;;
stop)
    [ ! -f "$G/UDC" ] || echo '' >"$G/UDC"
    if [ -f "$R/adbd.pid" ]; then
        pid=$(cat "$R/adbd.pid")
        if [ "$(readlink "/proc/$pid/exe" 2>/dev/null)" = "$B/bin/adbd" ]; then kill "$pid"; fi
        rm -f "$R/adbd.pid"
    fi
    ;;
*) echo 'Usage: usb-only.sh start|stop' >&2; exit 2 ;;
esac
