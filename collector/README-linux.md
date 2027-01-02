# Linux Collector Onboarding (Debian / Ubuntu / Proxmox VE)

Pure Python 3 stdlib collector (`collector/collector.py`) — no compiled binary or pip dependencies. Designed for Debian/Ubuntu servers and Proxmox VE hosts.

- **Hyper-V Linux guests:** Automatically reads `HostName` from `/var/lib/hyperv/.kvp_pool_3` (install `linux-cloud-tools-common` / `hyperv-daemons` if missing).
- **Proxmox VE hosts:** Automatically reads `/etc/pve/qemu-server/*.conf` (`smbios1` UUIDs + VM names) and links matching Windows and Linux VMs automatically — no per-guest config needed.
- **Software:** Reads installed packages via `dpkg-query` and flags `lib*`, kernel, and plumbing packages as `is_component` so apps stand out cleanly.

## Install on a Debian / Ubuntu / Proxmox Host

1. Copy the script and systemd units:
   ```bash
   sudo install -m 0755 collector/collector.py /usr/local/sbin/netgather-collector.py
   sudo install -m 0644 collector/netgather-linux.service /etc/systemd/system/
   sudo install -m 0644 collector/netgather-linux.timer /etc/systemd/system/
   ```

2. Create `/etc/netgather/agent.env` (`0600`) with an ingest token from **Settings → Agent Tokens**:
   ```bash
   sudo install -d -m 0700 /etc/netgather
   sudo tee /etc/netgather/agent.env >/dev/null <<'EOF'
   NETGATHER_URL=https://netgather.example.org/api/v1/ingest
   NETGATHER_TOKEN=<your-ingest-token>
   EOF
   sudo chmod 0600 /etc/netgather/agent.env
   ```

   *(Optional for standalone KVM/Proxmox guests whose host isn't running the collector yet: add `NETGATHER_HYPERVISOR_HOST=pve01.example.local` and `NETGATHER_HYPERVISOR_KIND=proxmox`.)*

3. Dry-run and enable the timer:
   ```bash
   sudo /usr/bin/python3 /usr/local/sbin/netgather-collector.py --dry-run | head -n 40
   sudo systemctl daemon-reload
   sudo systemctl enable --now netgather-linux.timer
   sudo systemctl start netgather-linux.service
   sudo journalctl -u netgather-linux.service -n 20 --no-pager
   ```

> **Note:** NetGather's ingest endpoint accepts RFC1918 source IPs only.
