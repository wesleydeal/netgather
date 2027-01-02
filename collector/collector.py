#!/usr/bin/env python3
"""NetGather Linux inventory collector (Debian / Ubuntu, pure Python 3 stdlib).

Supports:
- Hyper-V Linux guests (reads /var/lib/hyperv/.kvp_pool_3 HostName)
- Proxmox VE hosts (reads /etc/pve/qemu-server/*.conf smbios1 UUIDs into hosted_vms)
- Optional overrides via env/CLI for any VM host
"""

import argparse
import datetime
import json
import os
import platform
import re
import socket
import ssl
import subprocess
import sys
import urllib.error
import urllib.request

VERSION = "0.1.0"
DEFAULT_URL = "https://netgather.example.org/api/v1/ingest"
DEFAULT_CONFIG = "/etc/netgather/agent.env"

COMPONENT_PREFIXES = (
    "lib", "linux-image-", "linux-headers-", "linux-modules-", "linux-libc-",
    "linux-kbuild-", "linux-compiler-", "linux-base", "gcc-", "g++-", "cpp-",
    "fonts-", "perl-", "python3-", "node-", "gir1.2-", "locales", "tzdata",
    "ca-certificates", "bsdutils", "coreutils", "diffutils", "findutils",
    "grep", "gzip", "tar", "sed", "gawk", "mawk", "dash", "bash", "dpkg",
    "apt", "util-linux", "base-files", "base-passwd", "debianutils",
    "init-", "systemd", "udev", "kmod", "login", "mount", "ncurses-",
    "readline-", "zlib", "sensible-utils", "whiptail", "adduser",
)


def read_text(path):
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as f:
            return f.read().strip()
    except OSError:
        return ""


def run_cmd(args, timeout=15):
    try:
        res = subprocess.run(
            args, capture_output=True, text=True, timeout=timeout, check=False
        )
        return res.stdout if res.returncode == 0 else ""
    except (OSError, subprocess.SubprocessError):
        return ""


def load_env_file(path):
    out = {}
    if not path or not os.path.isfile(path):
        return out
    try:
        with open(path, "r", encoding="utf-8") as f:
            for line in f:
                s = line.strip()
                if not s or s.startswith("#") or "=" not in s:
                    continue
                k, v = s.split("=", 1)
                v = v.strip()
                if len(v) >= 2 and v[0] == v[-1] and v[0] in ("'", '"'):
                    v = v[1:-1]
                out[k.strip()] = v
    except OSError:
        pass
    return out


def format_uuid_from_machine_id(mid):
    s = re.sub(r"[^0-9a-fA-F]", "", mid or "").lower()
    if len(s) != 32:
        return ""
    return f"{s[0:8]}-{s[8:12]}-{s[12:16]}-{s[16:20]}-{s[20:32]}"


def clean_serial(s):
    s = (s or "").strip()
    if not s or s.lower() in (
        "none", "unknown", "to be filled by o.e.m.", "default string",
        "system serial number", "0", "not specified",
    ):
        return None
    return s


def read_os_release():
    info = {}
    for line in read_text("/etc/os-release").splitlines():
        if "=" not in line:
            continue
        k, v = line.split("=", 1)
        info[k.strip()] = v.strip().strip('"')
    return info


def read_hyperv_host():
    """Extract HostName from Hyper-V Linux Integration Services KVP pool 3."""
    path = "/var/lib/hyperv/.kvp_pool_3"
    if not os.path.isfile(path):
        return "", ""
    try:
        with open(path, "rb") as f:
            data = f.read()
    except OSError:
        return "", ""
    # Each KVP record is 512-byte key + 2048-byte value (NUL-padded UTF-8/ASCII).
    rec_size = 512 + 2048
    kv = {}
    for off in range(0, len(data) - rec_size + 1, rec_size):
        key = data[off : off + 512].split(b"\x00", 1)[0].decode("utf-8", "ignore").strip()
        val = data[off + 512 : off + rec_size].split(b"\x00", 1)[0].decode("utf-8", "ignore").strip()
        if key:
            kv[key] = val
    host = kv.get("HostName") or kv.get("PhysicalHostNameFullyQualified") or kv.get("PhysicalHostName") or ""
    vm = kv.get("VirtualMachineName") or ""
    return host.lower(), vm


def detect_virtualization(env_cfg):
    vendor = read_text("/sys/class/dmi/id/sys_vendor")
    product = read_text("/sys/class/dmi/id/product_name")
    bios_vendor = read_text("/sys/class/dmi/id/bios_vendor")
    virt_raw = run_cmd(["systemd-detect-virt"]).strip().lower()
    is_virt = bool(virt_raw and virt_raw != "none")
    hv_kind = ""
    hv_host = (env_cfg.get("NETGATHER_HYPERVISOR_HOST") or "").strip().lower()
    vm_name = (env_cfg.get("NETGATHER_VM_NAME") or "").strip()

    blob = f"{vendor} {product} {bios_vendor} {virt_raw}".lower()
    if "microsoft" in blob or "hyper-v" in blob or virt_raw == "microsoft":
        is_virt = True
        hv_kind = "hyperv"
        khost, kvm = read_hyperv_host()
        if not hv_host and khost:
            hv_host = khost
        if not vm_name and kvm:
            vm_name = kvm
    elif "qemu" in blob or "kvm" in blob or virt_raw in ("kvm", "qemu"):
        is_virt = True
        hv_kind = "proxmox" if ("proxmox" in blob or hv_host) else "kvm"
    elif "vmware" in blob or virt_raw == "vmware":
        is_virt = True
        hv_kind = "vmware"
    elif virt_raw == "lxc":
        is_virt = True
        hv_kind = "proxmox" if os.path.exists("/dev/pve") else "lxc"

    if env_cfg.get("NETGATHER_HYPERVISOR_KIND"):
        hv_kind = env_cfg["NETGATHER_HYPERVISOR_KIND"].strip().lower()
    return is_virt, hv_kind, hv_host, vm_name, vendor, product


def collect_proxmox_vms():
    """On Proxmox VE hosts, collect QEMU VM SMBIOS UUIDs + names so guests auto-link."""
    qemu_dir = "/etc/pve/qemu-server"
    if not os.path.isdir(qemu_dir):
        return None
    vms = []
    try:
        entries = sorted(os.listdir(qemu_dir))
    except OSError:
        return None
    for fname in entries:
        if not fname.endswith(".conf"):
            continue
        text = read_text(os.path.join(qemu_dir, fname))
        if not text:
            continue
        name = ""
        vm_uuid = ""
        for line in text.splitlines():
            s = line.strip()
            if s.startswith("["):
                # Stop at snapshot sections.
                break
            if s.startswith("name:"):
                name = s.split(":", 1)[1].strip()
            elif s.startswith("smbios1:"):
                m = re.search(r"uuid=([0-9a-fA-F-]+)", s)
                if m:
                    vm_uuid = m.group(1).upper()
        if vm_uuid:
            vms.append({
                "smbios_uuid": vm_uuid,
                "vm_name": name or fname[:-5],
                "guest_kind": "qemu",
            })
    return vms


def collect_hardware():
    cpu_model = ""
    cpu_threads = os.cpu_count() or 0
    phys_ids = set()
    cores_per_sock = {}
    cur_phys = None
    for line in read_text("/proc/cpuinfo").splitlines():
        if ":" not in line:
            continue
        k, v = [p.strip() for p in line.split(":", 1)]
        if k == "model name" and not cpu_model:
            cpu_model = v
        elif k == "physical id":
            cur_phys = v
            phys_ids.add(v)
        elif k == "cpu cores" and cur_phys is not None:
            try:
                cores_per_sock[cur_phys] = int(v)
            except ValueError:
                pass
    cpu_cores = sum(cores_per_sock.values()) if cores_per_sock else cpu_threads

    ram_bytes = 0
    for line in read_text("/proc/meminfo").splitlines():
        if line.startswith("MemTotal:"):
            parts = line.split()
            if len(parts) >= 2 and parts[1].isdigit():
                ram_bytes = int(parts[1]) * 1024
            break

    bios_ver = read_text("/sys/class/dmi/id/bios_version") or None

    disks = []
    lsblk_raw = run_cmd(["lsblk", "-J", "-b", "-d", "-o", "NAME,MODEL,SERIAL,SIZE,ROTA,TYPE"])
    if lsblk_raw:
        try:
            data = json.loads(lsblk_raw)
            idx = 0
            for dev in data.get("blockdevices") or []:
                if dev.get("type") != "disk":
                    continue
                size = int(dev.get("size") or 0)
                if size <= 0:
                    continue
                media = "HDD" if dev.get("rota") else "SSD"
                disks.append({
                    "index": idx,
                    "model": (dev.get("model") or dev.get("name") or "").strip() or None,
                    "serial": clean_serial(dev.get("serial")),
                    "media_type": media,
                    "size_bytes": size,
                    "health_status": None,
                })
                idx += 1
        except (ValueError, KeyError, TypeError):
            pass

    volumes = []
    df_raw = run_cmd(["df", "-B1", "--output=target,fstype,size,avail", "-x", "tmpfs", "-x", "devtmpfs", "-x", "squashfs", "-x", "overlay", "-x", "efivarfs", "-x", "tracefs", "-x", "cgroup2"])
    for line in df_raw.splitlines()[1:]:
        parts = line.split()
        if len(parts) < 4:
            continue
        mnt, fstype, sz, av = parts[0], parts[1], parts[2], parts[3]
        if not mnt.startswith("/") or mnt.startswith(("/proc", "/sys", "/run", "/dev", "/boot/efi")):
            continue
        try:
            volumes.append({
                "disk_index": None,
                "mount_point": mnt,
                "label": None,
                "filesystem": fstype,
                "size_bytes": int(sz),
                "free_bytes": int(av),
            })
        except ValueError:
            pass

    return {
        "bios_version": bios_ver,
        "cpu_model": cpu_model or None,
        "cpu_cores": cpu_cores,
        "cpu_threads": cpu_threads,
        "ram_bytes": ram_bytes,
        "dimms": [],
        "disks": disks,
        "volumes": volumes,
    }


def collect_time():
    tz = read_text("/etc/timezone") or None
    offset_min = int(datetime.datetime.now().astimezone().utcoffset().total_seconds() // 60)
    source = None
    offset_ms = None
    sync_ok = None

    chrony = run_cmd(["chronyc", "tracking"])
    if chrony:
        for line in chrony.splitlines():
            if line.startswith("Reference ID"):
                m = re.search(r"\(([^)]+)\)", line)
                if m:
                    source = m.group(1).strip()
            elif line.startswith("System time"):
                m = re.search(r"([0-9.]+)\s+seconds\s+(fast|slow)", line)
                if m:
                    val = float(m.group(1)) * 1000.0
                    offset_ms = round(val if m.group(2) == "fast" else -val, 2)
            elif line.startswith("Leap status"):
                sync_ok = "normal" in line.lower()
        if not tz:
            td = run_cmd(["timedatectl", "show", "-p", "Timezone"])
            for line in td.splitlines():
                k, sep, v = line.partition("=")
                if sep and k.strip() == "Timezone" and v.strip():
                    tz = v.strip()
    else:
        td = run_cmd(["timedatectl", "show", "-p", "NTPSynchronized", "-p", "Timezone"])
        for line in td.splitlines():
            k, sep, v = line.partition("=")
            if not sep:
                continue
            k = k.strip()
            v = v.strip()
            if k == "NTPSynchronized" and v:
                sync_ok = v.lower() == "yes"
            elif k == "Timezone" and v:
                tz = v

    return {
        "timezone": tz,
        "utc_offset_minutes": offset_min,
        "source": source,
        "offset_ms": offset_ms,
        "sync_ok": sync_ok,
    }


def is_virtual_nic(name):
    n = (name or "").lower()
    return n == "lo" or n.startswith((
        "veth", "docker", "br-", "virbr", "fwbr", "fwpr", "fwln", "tap",
        "tun", "wt", "wg", "tailscale", "cni", "flannel", "kube", "vmbr", "bond",
    ))


def collect_network():
    raw = run_cmd(["ip", "-j", "addr", "show"])
    if not raw:
        return []
    try:
        ifaces = json.loads(raw)
    except ValueError:
        return []

    gw = None
    routes_raw = run_cmd(["ip", "-j", "route", "show", "default"])
    if routes_raw:
        try:
            rlist = json.loads(routes_raw)
            if rlist and rlist[0].get("gateway"):
                gw = rlist[0]["gateway"]
        except (ValueError, KeyError, IndexError):
            pass

    dns_servers = []
    for line in read_text("/etc/resolv.conf").splitlines():
        s = line.strip()
        if s.startswith("nameserver "):
            parts = s.split()
            if len(parts) >= 2:
                dns_servers.append(parts[1])

    out = []
    for iface in ifaces:
        name = iface.get("ifname") or ""
        if name == "lo":
            continue
        mac = (iface.get("address") or "").strip().upper()
        if mac == "00:00:00:00:00:00":
            mac = ""
        ipv4 = []
        ipv6 = []
        for ai in iface.get("addr_info") or []:
            fam = ai.get("family")
            loc = ai.get("local")
            plen = ai.get("prefixlen")
            if not loc:
                continue
            if fam == "inet":
                ipv4.append(f"{loc}/{plen}" if plen is not None else loc)
            elif fam == "inet6" and ai.get("scope") != "link":
                ipv6.append(f"{loc}/{plen}" if plen is not None else loc)
        is_virt = is_virtual_nic(name)
        flags = iface.get("flags") or []
        link_up = "UP" in flags and iface.get("operstate", "").upper() != "DOWN"
        if is_virt and not ipv4:
            continue
        spd_raw = read_text(f"/sys/class/net/{name}/speed")
        spd = int(spd_raw) if spd_raw.isdigit() and int(spd_raw) > 0 else None
        out.append({
            "name": name,
            "mac": mac or None,
            "adapter_type": "virtual" if is_virt else "ethernet",
            "is_virtual": is_virt,
            "link_up": link_up,
            "link_speed_mbps": spd,
            "ipv4": ipv4,
            "ipv6": ipv6,
            "gateway": gw if (not is_virt and ipv4) else None,
            "dhcp_server": None,
            "dns_servers": dns_servers if (not is_virt and ipv4) else [],
            "dns_domain": None,
        })
    return out


def is_linux_component(pkg_name):
    n = (pkg_name or "").lower()
    if n.endswith(("-dev", "-dbg", "-doc", "-common", "-data", "-bin", "-utils")):
        return True
    return n.startswith(COMPONENT_PREFIXES)


def collect_software():
    warnings = []
    out = []
    raw = run_cmd(["dpkg-query", "-W", "-f=${binary:Package}\t${Version}\t${Architecture}\t${db:Status-Abbrev}\n"], timeout=25)
    if not raw:
        warnings.append("dpkg-query unavailable or returned empty")
        return out, warnings
    for line in raw.splitlines():
        parts = line.split("\t")
        if len(parts) < 4:
            continue
        name, ver, arch, status = parts[0].strip(), parts[1].strip(), parts[2].strip(), parts[3].strip()
        if not name or not status.startswith("ii"):
            continue
        out.append({
            "name": name,
            "version": ver or None,
            "publisher": None,
            "arch": arch or None,
            "scope": "machine",
            "install_user": "",
            "install_date": None,
            "source": "dpkg",
            "is_component": is_linux_component(name),
        })
    return out, warnings


def collect_users():
    # Track real interactive human accounts (UID >= 1000, real shell).
    human = {}
    for line in read_text("/etc/passwd").splitlines():
        parts = line.split(":")
        if len(parts) < 7:
            continue
        user, uid_s, shell = parts[0], parts[2], parts[6]
        if not uid_s.isdigit():
            continue
        uid = int(uid_s)
        if uid < 1000 or uid >= 65000:
            continue
        if shell.endswith(("/nologin", "/false", "/sync")):
            continue
        human[user] = {"username": user, "sid": str(uid), "last_use_at": None, "last_profile_write_at": None, "recent_logon_count": 0}

    last_raw = run_cmd(["last", "-F", "-n", "100"])
    if last_raw:
        for line in last_raw.splitlines():
            parts = line.split()
            if not parts or parts[0] in ("reboot", "shutdown", "wtmp"):
                continue
            u = parts[0]
            if u in human:
                human[u]["recent_logon_count"] += 1
    current_user = None
    who_raw = run_cmd(["who"])
    for line in who_raw.splitlines():
        parts = line.split()
        if parts and parts[0] in human:
            current_user = parts[0]
            break

    return {
        "current_user": current_user,
        "profiles": list(human.values()),
    }


def build_payload(env_cfg):
    hostname = socket.gethostname().split(".")[0]
    fqdn = socket.getfqdn()
    domain = ""
    if "." in fqdn:
        domain = fqdn.split(".", 1)[1].lower()

    dmi_uuid = read_text("/sys/class/dmi/id/product_uuid").upper()
    if dmi_uuid in ("", "00000000-0000-0000-0000-000000000000", "FFFFFFFF-FFFF-FFFF-FFFF-FFFFFFFFFFFF"):
        dmi_uuid = format_uuid_from_machine_id(read_text("/etc/machine-id")).upper()
    serial = clean_serial(read_text("/sys/class/dmi/id/product_serial"))

    is_virt, hv_kind, hv_host, vm_name, vendor, product = detect_virtualization(env_cfg)
    os_rel = read_os_release()
    os_name = os_rel.get("PRETTY_NAME") or os_rel.get("NAME") or "Linux"
    os_ver = os_rel.get("VERSION_ID") or ""
    os_build = platform.release()

    last_boot = None
    try:
        with open("/proc/uptime", "r", encoding="utf-8") as f:
            up_sec = float(f.read().split()[0])
            boot_dt = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(seconds=up_sec)
            last_boot = boot_dt.strftime("%Y-%m-%dT%H:%M:%SZ")
    except (OSError, ValueError, IndexError):
        pass

    sw, warnings = collect_software()
    hosted_vms = collect_proxmox_vms()

    payload = {
        "schema_version": 1,
        "platform": "linux",
        "collector": {
            "name": "linux-py",
            "version": VERSION,
            "run_context": "systemd_timer",
        },
        "collected_at": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "device_identity": {
            "hostname": hostname,
            "fqdn": fqdn if "." in fqdn else hostname,
            "domain": domain,
            "domain_joined": False,
            "smbios_uuid": dmi_uuid or None,
            "serial": serial,
            "product_type": 3,  # Server
            "is_virtual": is_virt,
            "hypervisor_host": hv_host or None,
            "hypervisor_kind": hv_kind or None,
            "vm_name": vm_name or None,
            "manufacturer": vendor or None,
            "model": product or None,
            "sku": None,
        },
        "hardware": collect_hardware(),
        "os": {
            "name": os_name,
            "version": os_ver or None,
            "build": os_build or None,
            "arch": platform.machine() or None,
            "boot_mode": "UEFI" if os.path.isdir("/sys/firmware/efi") else "BIOS",
            "secure_boot": None,
            "license_status": None,
            "license_channel": None,
            "last_boot_at": last_boot,
        },
        "time": collect_time(),
        "network": collect_network(),
        "updates": [],
        "software": sw,
        "software_scope_info": {
            "machine": True,
            "users": [],
            "appx": False,
        },
        "users": collect_users(),
        "printers": [],
        "displays": [],
        "collector_warnings": warnings,
    }
    if hosted_vms is not None:
        payload["hosted_vms"] = hosted_vms
    return payload


def main():
    ap = argparse.ArgumentParser(description="NetGather Linux collector (Debian/Ubuntu)")
    ap.add_argument("--config", default=DEFAULT_CONFIG, help="Path to agent.env")
    ap.add_argument("--url", default="", help="Override ingest URL")
    ap.add_argument("--token", default="", help="Override bearer token")
    ap.add_argument("--hypervisor-host", default="", help="Override hypervisor hostname (e.g. Proxmox node)")
    ap.add_argument("--vm-name", default="", help="Override VM name")
    ap.add_argument("--dry-run", action="store_true", help="Print JSON payload without sending")
    args = ap.parse_args()

    env_cfg = load_env_file(args.config)
    for k in ("NETGATHER_URL", "NETGATHER_TOKEN", "NETGATHER_HYPERVISOR_HOST", "NETGATHER_HYPERVISOR_KIND", "NETGATHER_VM_NAME"):
        if os.environ.get(k):
            env_cfg[k] = os.environ[k]
    if args.hypervisor_host:
        env_cfg["NETGATHER_HYPERVISOR_HOST"] = args.hypervisor_host
    if args.vm_name:
        env_cfg["NETGATHER_VM_NAME"] = args.vm_name

    payload = build_payload(env_cfg)
    raw = json.dumps(payload, separators=(",", ":")).encode("utf-8")

    if args.dry_run:
        sys.stdout.write(json.dumps(payload, indent=2) + "\n")
        return 0

    url = (args.url or env_cfg.get("NETGATHER_URL") or DEFAULT_URL).strip()
    token = (args.token or env_cfg.get("NETGATHER_TOKEN") or "").strip()
    if not token:
        sys.stderr.write("error: NETGATHER_TOKEN is required (set in /etc/netgather/agent.env or --token)\n")
        return 1

    req = urllib.request.Request(
        url,
        data=raw,
        headers={
            "Content-Type": "application/json",
            "Authorization": f"Bearer {token}",
            "User-Agent": f"netgather-linux/{VERSION}",
        },
        method="POST",
    )
    ctx = ssl.create_default_context()
    try:
        with urllib.request.urlopen(req, context=ctx, timeout=20) as resp:
            if 200 <= resp.status < 300:
                print(f"ok ({resp.status}) bytes={len(raw)} packages={len(payload['software'])}")
                return 0
            sys.stderr.write(f"error: unexpected HTTP {resp.status}\n")
            return 1
    except urllib.error.HTTPError as e:
        body = e.read().decode("utf-8", "replace")[:200]
        sys.stderr.write(f"error: HTTP {e.code} {body}\n")
        return 1
    except Exception as e:
        sys.stderr.write(f"error: {e}\n")
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
