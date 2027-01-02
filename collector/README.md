# NetGather Windows Collector

Pure PowerShell 5.1 script ([collector.ps1](collector.ps1)) for domain-joined Windows desktops and servers. No compiled binaries required, and **no offline `NTUSER.DAT` hive mounting**.

## Quick Local Test

```powershell
# Full inventory dry-run:
.\collector.ps1 -DryRun

# Fast user-login partial report dry-run:
.\collector.ps1 -UserOnly -DryRun

# Send a test report to a local server:
.\collector.ps1 -Endpoint "http://127.0.0.1:8080/api/v1/ingest" -Token "<token>"
```

## GPO Scheduled Task Rollout (Two Tasks, Both as `SYSTEM`)

Copy `collector.ps1` to a read-only AD share (e.g., `\\example.local\NETLOGON\NetGather\collector.ps1`), and create ingest tokens in **NetGather → Settings → Agent Tokens**.

### 1. Full Inventory Task
- Run as: `NT AUTHORITY\SYSTEM`
- Triggers: **At startup** (random delay 2 min) + **Daily** (repeat every 6 hours, random delay 30 min)
- Arguments:
  ```
  -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "\\example.local\NETLOGON\NetGather\collector.ps1" -Endpoint "https://netgather.example.org/api/v1/ingest" -Token "<token>"
  ```

### 2. User-Login App Task (`-UserOnly`)
- Run as: `NT AUTHORITY\SYSTEM` (**not** in the user's context — keeps the token out of user sessions and waits until `ProfSvc` has cleanly loaded `HKU\<SID>`)
- Trigger: **At log on** (any user, **delay 45 seconds**)
- Arguments:
  ```
  -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "\\example.local\NETLOGON\NetGather\collector.ps1" -UserOnly -Endpoint "https://netgather.example.org/api/v1/ingest" -Token "<token>"
  ```
- Updates only the signed-in user's per-user registry and AppX software without overwriting machine inventory, other users, or full report ordering.

Settings for both: *Do not start a new instance* if already running; stop task if it runs longer than 5 minutes.

## Risk Acceptance: Token Provisioning
Passing `-Token` in Scheduled Task arguments exposes the fleet ingest token to administrators and anyone able to read task XML/command-line auditing. **Accepted risk for v1:** the ingest endpoint is strictly write-only (returns no inventory data or commands) and restricted to RFC1918 source addresses, so token exposure is limited to spoofed inventory entries until rotated.

## Notes
- Per-user software is read from loaded `HKU\<SID>` hives using pure `.NET` `RegistryKey` handles with explicit disposal, plus non-system AppX packages via `Get-AppxPackage -AllUsers` (frameworks, resource packages, and `SignatureKind == System` are skipped).
- If a collection section fails, it emits JSON `null` (not `[]`) so the server preserves prior data; if `Get-AppxPackage` fails/is unavailable, `software_scope_info.appx` is `false` so prior AppX rows are preserved.
