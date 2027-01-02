# Network Polling Setup (Switches & Ruckus SmartZone)

NetGather polls switches over read-only **SNMPv3** (pure Go via `gosnmp`) and **Ruckus SmartZone** controllers over their read-only HTTPS Public REST API.

All credentials stay in your deployment `.env` file (never stored in SQLite). Device entries (host/IP, name, building, model hint, profile name) are managed in **Settings → Network Devices**.

---

## 1. Environment Variables (`.env`)

```env
NETGATHER_NET_POLL_INTERVAL_MINUTES=10

# Default SNMPv3 profile (used by profile="default")
NETGATHER_SNMP_VERSION=3
NETGATHER_SNMP_USER=netgather
NETGATHER_SNMP_AUTH_PROTO=SHA
NETGATHER_SNMP_AUTH_PASS=<strong-auth-passphrase>
NETGATHER_SNMP_PRIV_PROTO=AES
NETGATHER_SNMP_PRIV_PASS=<strong-priv-passphrase>

# Ruckus SmartZone 100 (read-only API account, self-signed cert)
NETGATHER_SZ_USER=netgather-ro
NETGATHER_SZ_PASS=<strong-api-password>
NETGATHER_SZ_API_VERSION=v9_1
NETGATHER_SZ_INSECURE_SKIP_VERIFY=true
```

If an older switch (e.g. a `J9298A`/`J9299A` 2520G or `ICX6610`) needs different credentials or ciphers, add a named profile in `.env` and set that device's **Profile** field in Settings to `legacy` (or `icx`):

```env
NETGATHER_SNMP_PROFILE_LEGACY_VERSION=3
NETGATHER_SNMP_PROFILE_LEGACY_USER=netgather
NETGATHER_SNMP_PROFILE_LEGACY_AUTH_PROTO=SHA
NETGATHER_SNMP_PROFILE_LEGACY_AUTH_PASS=<auth-pass>
NETGATHER_SNMP_PROFILE_LEGACY_PRIV_PROTO=DES
NETGATHER_SNMP_PROFILE_LEGACY_PRIV_PASS=<priv-pass>
```

---

## 2. ArubaOS-Switch / ProCurve CLI Setup

Applies to `J9851A` (5412R zl2), `J8698A` (5412zl), `J8697A` (5406zl), `JL256A` (2930F), `J9729A` (2920), `J9776A` (2530), `J9299A` (2520G-24-PoE), and `J9298A` (2520G-8-PoE):

```text
configure
lldp run
snmpv3 enable
snmpv3 user netgather auth sha "<auth-pass>" priv aes "<priv-pass>"
snmpv3 group operatorauth user netgather sec-model ver3
snmpv3 restricted-access
snmp-server response-source dst-ip-of-request
no snmp-server community public
write memory
```

> **Notes:**
> - On ArubaOS-Switch / ProVision, the built-in read-only SNMPv3 group is `operatorauth` (`operatorpriv` is not a valid group name).
> - On L3 routing switches (e.g., `5412R`, `5412zl`), set `snmp-server response-source dst-ip-of-request`; otherwise RFC 1517 source-IP selection may reply from another VLAN SVI and cause SNMP timeouts.
> - On older `J.15.x` (`2520G`) or `K.15.x` (`5406zl`/`5412zl`) builds, confirm `aes` is accepted by `snmpv3 user ... priv ?`. If needed, restrict `ip authorized-managers <netgather-host-ip> 255.255.255.255 access operator`.

---

## 3. Brocade / Ruckus ICX6610-48P-PE (FastIron) CLI Setup

```text
configure terminal
lldp run
snmp-server view netgather-ro 1.3.6.1 include
snmp-server group netgather-grp v3 priv read netgather-ro
snmp-server user netgather netgather-grp v3 auth sha <auth-pass> priv aes <priv-pass>
write memory
```

---

## 4. Ruckus SmartZone Setup

1. In the SmartZone web UI: **Administration → Admins and Roles → Roles**, create a read-only role (or use the built-in **Read-Only** / **Network Operations** role with **Read** access to APs and Clients).
2. Under **Administrators**, create a local user `netgather-ro` assigned to that read-only role.
3. Ensure your NetGather host can reach `https://<sz-ip>:8443/wsg/api/public/v9_1/session`.

---

## 5. Dry-Run Probe Before Enabling

From your NetGather host, test a switch and SmartZone without writing to SQLite:

```bash
sudo docker exec netgather-app-1 /usr/local/bin/netgather -probe-network <switch-ip> -probe-kind switch
sudo docker exec netgather-app-1 /usr/local/bin/netgather -probe-network <sz-ip> -probe-kind smartzone
```
