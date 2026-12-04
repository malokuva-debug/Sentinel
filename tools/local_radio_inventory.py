#!/usr/bin/env python3
"""SENTINEL safe local Wi-Fi/Bluetooth/LAN inventory.

Discovery only: no association, pairing, authentication attempts, deauth,
packet injection, credential capture, exploitation, or data extraction.
Run only on networks/devices you own or are explicitly authorized to assess.
"""
from __future__ import annotations
import argparse, ipaddress, json, shutil, subprocess, sys, time
from datetime import datetime, timezone

CONFIRM = "I AM AUTHORIZED TO INVENTORY THIS LOCAL ENVIRONMENT"

def run(argv: list[str], timeout: int = 20) -> tuple[int, str]:
    try:
        p = subprocess.run(argv, capture_output=True, text=True, timeout=timeout, check=False)
        return p.returncode, (p.stdout or "") + (p.stderr or "")
    except FileNotFoundError:
        return 127, f"Required command not found: {argv[0]}"
    except subprocess.TimeoutExpired:
        return 124, f"Timed out after {timeout}s: {argv[0]}"

def wifi_inventory() -> dict:
    if not shutil.which("nmcli"):
        return {"status": "unavailable", "reason": "nmcli not installed"}
    # --rescan no reads NetworkManager's current scan cache; it does not initiate a scan.
    rc, out = run(["nmcli", "-t", "--escape", "yes", "-f", "IN-USE,SSID,BSSID,CHAN,FREQ,RATE,SIGNAL,SECURITY", "dev", "wifi", "list", "--rescan", "no"])
    rows = []
    for line in out.splitlines():
        cols = line.split(":")
        if len(cols) < 8:
            continue
        rows.append({"in_use": cols[0] == "*", "ssid": cols[1], "bssid": cols[2], "channel": cols[3], "frequency": cols[4], "rate": cols[5], "signal": cols[6], "security": cols[7]})
    return {"status": "ok" if rc == 0 else "error", "observations": rows, "note": "Cached nearby access-point metadata only; no connection or authentication attempted."}

def bluetooth_inventory(seconds: int) -> dict:
    if not shutil.which("bluetoothctl"):
        return {"status": "unavailable", "reason": "bluetoothctl not installed"}
    # Bounded Bluetooth LE/classic inquiry; never pairs or connects.
    # Do not change adapter power state; if Bluetooth is off, discovery may fail.
    run(["bluetoothctl", "scan", "on"], 5)
    time.sleep(seconds)
    _, listing = run(["bluetoothctl", "devices"], 8)
    run(["bluetoothctl", "scan", "off"], 5)
    devices = []
    for line in listing.splitlines():
        bits = line.strip().split(" ", 2)
        if len(bits) >= 3 and bits[0] == "Device":
            devices.append({"address": bits[1], "name": bits[2]})
    return {"status": "ok", "observations": devices, "note": "Discovery metadata only; no pairing, connection, service interaction, or exploitation."}

def neighbor_inventory() -> dict:
    if not shutil.which("ip"):
        return {"status": "unavailable", "reason": "iproute2 not installed"}
    rc, out = run(["ip", "-j", "neigh", "show"], 10)
    try:
        items = json.loads(out) if rc == 0 else []
    except json.JSONDecodeError:
        items = []
    return {"status": "ok" if rc == 0 else "error", "observations": items, "note": "Local kernel neighbor cache; not a network sweep."}

def subnet_discovery(cidr: str | None, authorized: bool) -> dict | None:
    if not cidr:
        return None
    net = ipaddress.ip_network(cidr, strict=False)
    if not net.is_private or net.num_addresses > 256:
        raise ValueError("Only private IPv4/IPv6 ranges of at most 256 addresses are accepted (IPv4 /24 or smaller).")
    if not authorized:
        raise ValueError("Subnet discovery requires --authorized and the exact confirmation phrase.")
    if not shutil.which("nmap"):
        return {"status": "unavailable", "reason": "nmap not installed"}
    rc, out = run(["nmap", "-sn", "-n", "-T2", "--max-retries", "1", str(net)], 90)
    hosts = [line.strip() for line in out.splitlines() if "Nmap scan report for" in line or "Host is up" in line]
    return {"status": "ok" if rc in (0, 1) else "error", "subnet": str(net), "observations": hosts, "note": "Host discovery only (-sn); no port or vulnerability scan was run."}

def main() -> int:
    ap = argparse.ArgumentParser(description="Safe local Wi-Fi, Bluetooth and LAN inventory for SENTINEL AI")
    ap.add_argument("--bluetooth-seconds", type=int, default=12, choices=range(5, 31))
    ap.add_argument("--subnet", help="Optional private CIDR, maximum 256 addresses, e.g. 192.168.1.0/24")
    ap.add_argument("--authorized", action="store_true", help="Confirm authorization for the selected local subnet")
    ap.add_argument("--confirm", help="Must exactly match the authorization phrase shown in the help text")
    ap.add_argument("--output", default="sentinel-local-inventory.json")
    args = ap.parse_args()
    if args.subnet and (not args.authorized or args.confirm != CONFIRM):
        ap.error(f"For --subnet, pass --authorized --confirm '{CONFIRM}'")
    report = {
        "product": "SENTINEL AI", "module": "local-radio-inventory", "generated_at": datetime.now(timezone.utc).isoformat(),
        "safety": "Discovery only. No exploitation, authentication attempts, pairing, deauthentication, packet injection, or credential collection.",
        "wifi": wifi_inventory(), "bluetooth": bluetooth_inventory(args.bluetooth_seconds), "local_neighbors": neighbor_inventory(),
        "subnet_discovery": subnet_discovery(args.subnet, args.authorized),
    }
    with open(args.output, "w", encoding="utf-8") as f:
        json.dump(report, f, indent=2, ensure_ascii=False)
    print(json.dumps(report, indent=2, ensure_ascii=False))
    print(f"\nSaved: {args.output}")
    return 0

if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (ValueError, OSError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        raise SystemExit(2)
