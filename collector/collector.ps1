<#
.SYNOPSIS
  NetGather Windows inventory collector (PowerShell 5.1 compatible, zero compiled binaries).
.DESCRIPTION
  Collects hardware, OS, security state, time sync (including measured clock offset),
  network adapters/MACs, storage, Windows updates, user profiles, machine-wide software,
  loaded per-user HKU software, and non-system AppX packages.

  Never mounts offline NTUSER.DAT hives. Use -UserOnly on an "At log on (any user)"
  GPO Scheduled Task (30-60s delay, running as NT AUTHORITY\SYSTEM) to send fast
  per-user software updates without overwriting machine inventory or other users.

  Failed sections are emitted as null (not empty arrays) so the server preserves prior state.
#>
[CmdletBinding()]
param(
    [string]$Endpoint = "https://netgather.example.org/api/v1/ingest",
    [string]$Token = $env:NETGATHER_INGEST_TOKEN,
    [int]$TimeoutSeconds = 20,
    [switch]$UserOnly,
    [switch]$SkipLicense,
    [switch]$RefreshLicense,
    [switch]$DryRun
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"
$warnings = New-Object System.Collections.Generic.List[string]

function Get-Prop {
    param($Obj, [string]$Name)
    if ($null -eq $Obj) { return $null }
    $prop = $Obj.PSObject.Properties[$Name]
    if ($null -eq $prop) { return $null }
    return $prop.Value
}

function Get-OptionalString {
    param($Value)
    if ($null -eq $Value) { return $null }
    $s = [string]$Value
    if ([string]::IsNullOrWhiteSpace($s)) { return $null }
    return $s.Trim()
}

function Format-UtcIso {
    param($Dt)
    if ($null -eq $Dt) { return $null }
    try { return ([datetime]$Dt).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ") }
    catch { return $null }
}

function Read-UninstallKeyNet {
    param(
        [Microsoft.Win32.RegistryKey]$RootKey,
        [string]$SubKeyPath,
        [string]$Scope,
        [string]$InstallUser,
        [string]$ArchHint,
        [string]$Source
    )
    $items = New-Object System.Collections.Generic.List[object]
    $baseKey = $null
    try {
        $baseKey = $RootKey.OpenSubKey($SubKeyPath, $false)
        if ($null -eq $baseKey) { return $items }
        foreach ($childName in $baseKey.GetSubKeyNames()) {
            $childKey = $null
            try {
                $childKey = $baseKey.OpenSubKey($childName, $false)
                if ($null -eq $childKey) { continue }
                $name = Get-OptionalString ($childKey.GetValue("DisplayName", $null))
                if (-not $name) { continue }
                $sysComp = $childKey.GetValue("SystemComponent", $null)
                if ($null -ne $sysComp -and ([string]$sysComp) -eq "1") { continue }
                $relType = Get-OptionalString ($childKey.GetValue("ReleaseType", $null))
                if ($relType -and $relType -match "Update|Hotfix|Security Update") { continue }

                $rawDate = Get-OptionalString ($childKey.GetValue("InstallDate", $null))
                $isoDate = $null
                if ($rawDate -and $rawDate -match '^\d{8}$') {
                    $isoDate = "{0}-{1}-{2}" -f $rawDate.Substring(0,4), $rawDate.Substring(4,2), $rawDate.Substring(6,2)
                }
                $items.Add([ordered]@{
                    name         = $name
                    version      = (Get-OptionalString ($childKey.GetValue("DisplayVersion", $null)))
                    publisher    = (Get-OptionalString ($childKey.GetValue("Publisher", $null)))
                    arch         = $ArchHint
                    scope        = $Scope
                    install_user = $InstallUser
                    install_date = $isoDate
                    source       = $Source
                })
            } finally {
                if ($null -ne $childKey) { $childKey.Dispose() }
            }
        }
    } finally {
        if ($null -ne $baseKey) { $baseKey.Dispose() }
    }
    return $items
}

function Read-AppXPackages {
    param(
        [hashtable]$SidToAccount,
        [string[]]$FilterUsers,
        [ref]$Succeeded
    )
    $items = New-Object System.Collections.Generic.List[object]
    $Succeeded.Value = $false
    try {
        $pkgs = Get-AppxPackage -AllUsers -ErrorAction Stop
        $filterSet = @{}
        if ($null -ne $FilterUsers) {
            foreach ($fu in $FilterUsers) {
                if ($fu) { $filterSet[$fu.ToLowerInvariant()] = $true }
            }
        }
        foreach ($pkg in $pkgs) {
            if ([bool](Get-Prop $pkg "IsFramework")) { continue }
            if ([bool](Get-Prop $pkg "IsResourcePackage")) { continue }
            $sig = Get-OptionalString (Get-Prop $pkg "SignatureKind")
            if ($sig -eq "System") { continue }
            $name = Get-OptionalString (Get-Prop $pkg "Name")
            if (-not $name) { continue }
            $ver = Get-OptionalString (Get-Prop $pkg "Version")
            $pub = Get-OptionalString (Get-Prop $pkg "Publisher")
            $arch = Get-OptionalString (Get-Prop $pkg "Architecture")

            $userInfos = Get-Prop $pkg "PackageUserInformation"
            if ($null -eq $userInfos) { continue }
            foreach ($ui in @($userInfos)) {
                $installState = Get-OptionalString (Get-Prop $ui "InstallState")
                if ($installState -and $installState -notmatch "Installed|Staged") { continue }
                $userSidObj = Get-Prop $ui "UserSecurityId"
                $sidStr = Get-OptionalString (Get-Prop $userSidObj "Sid")
                $acct = Get-OptionalString (Get-Prop $userSidObj "Username")
                if ($sidStr -and $SidToAccount.ContainsKey($sidStr)) {
                    $acct = $SidToAccount[$sidStr]
                } elseif (-not $acct -and $sidStr) {
                    try { $acct = (New-Object System.Security.Principal.SecurityIdentifier($sidStr)).Translate([System.Security.Principal.NTAccount]).Value }
                    catch { $acct = $null }
                }
                if (-not $acct) { continue }
                if ($filterSet.Count -gt 0 -and -not $filterSet.ContainsKey($acct.ToLowerInvariant())) { continue }
                $items.Add([ordered]@{
                    name         = $name
                    version      = $ver
                    publisher    = $pub
                    arch         = $arch
                    scope        = "user"
                    install_user = $acct
                    install_date = $null
                    source       = "appx"
                })
            }
        }
        $Succeeded.Value = $true
    } catch {
        $msg = ($_.Exception.Message -replace '\s+', ' ').Trim()
        if ($msg.Length -gt 100) { $msg = $msg.Substring(0, 100) }
        $warnings.Add("AppX query failed: $msg")
    }
    return $items
}

# ---- Core Identity (minimal -Property queries for speed in both Full and -UserOnly modes) ----
$cs = $null; $csp = $null; $bios = $null; $os = $null
try {
    if ($UserOnly) {
        $cs   = Get-CimInstance -ClassName Win32_ComputerSystem -Property Domain,PartOfDomain,UserName,Model,Manufacturer,SystemSKUNumber -ErrorAction Stop
        $csp  = Get-CimInstance -ClassName Win32_ComputerSystemProduct -Property UUID -ErrorAction SilentlyContinue
        $bios = Get-CimInstance -ClassName Win32_BIOS -Property SerialNumber -ErrorAction SilentlyContinue
        $os   = Get-CimInstance -ClassName Win32_OperatingSystem -Property ProductType -ErrorAction Stop
    } else {
        $cs   = Get-CimInstance -ClassName Win32_ComputerSystem -Property Domain,PartOfDomain,UserName,Model,Manufacturer,SystemSKUNumber,TotalPhysicalMemory -ErrorAction Stop
        $csp  = Get-CimInstance -ClassName Win32_ComputerSystemProduct -Property UUID -ErrorAction SilentlyContinue
        $bios = Get-CimInstance -ClassName Win32_BIOS -Property SerialNumber,SMBIOSBIOSVersion -ErrorAction SilentlyContinue
        $os   = Get-CimInstance -ClassName Win32_OperatingSystem -Property ProductType,Caption,BuildNumber,OSArchitecture,LastBootUpTime -ErrorAction Stop
    }
} catch {
    $warnings.Add("Core CIM query failed: $($_.Exception.Message)")
}

$model = Get-OptionalString (Get-Prop $cs "Model")
$mfg   = Get-OptionalString (Get-Prop $cs "Manufacturer")
$isVirtual = ($null -ne $model -and $model -match "Virtual|VMware|KVM|QEMU|Hyper-V|Bochs") -or ($null -ne $mfg -and $mfg -match "QEMU|VMware|Xen|innotek")

# Hyper-V guest -> host mapping via Integration Services registry keys (instant, zero extra WMI).
$hypervisorHost = $null
$vmName = $null
$hvKey = $null
try {
    $hvKey = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey("SOFTWARE\Microsoft\Virtual Machine\Guest\Parameters", $false)
    if ($null -ne $hvKey) {
        $hypervisorHost = Get-OptionalString ($hvKey.GetValue("PhysicalHostNameFullyQualified", $null))
        if (-not $hypervisorHost) {
            $hypervisorHost = Get-OptionalString ($hvKey.GetValue("HostName", $null))
        }
        $vmName = Get-OptionalString ($hvKey.GetValue("VirtualMachineName", $null))
        if ($hypervisorHost -or $vmName) { $isVirtual = $true }
    }
} finally {
    if ($null -ne $hvKey) { $hvKey.Dispose() }
}
$hostname = $env:COMPUTERNAME
$domain   = Get-OptionalString (Get-Prop $cs "Domain")
$fqdn     = if ($domain) { "$hostname.$domain" } else { $hostname }
$prodType = Get-Prop $os "ProductType"
if ($null -eq $prodType) { $prodType = 1 }
$currentUser = Get-OptionalString (Get-Prop $cs "UserName")

# Map loaded HKU SIDs -> accounts (zero offline hive mounting).
# Include both AD/local user SIDs (S-1-5-21-*) and Entra ID user SIDs (S-1-12-1-*).
function Resolve-SidAccount {
    param([string]$Sid, [string]$FallbackPath)
    try {
        return (New-Object System.Security.Principal.SecurityIdentifier($Sid)).Translate([System.Security.Principal.NTAccount]).Value
    } catch {
        $p = $FallbackPath
        if (-not $p) {
            try {
                $pl = Get-ItemProperty -LiteralPath "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList\$Sid" -Name ProfileImagePath -ErrorAction Stop
                $p = Get-OptionalString (Get-Prop $pl "ProfileImagePath")
            } catch {}
        }
        if ($p) {
            $leaf = Split-Path -Leaf $p
            if ($leaf) {
                if ($Sid -like 'S-1-12-1-*') { return "AzureAD\$leaf" }
                return $leaf
            }
        }
        return $null
    }
}

$sidToAccount = @{}
$loadedUsers = New-Object System.Collections.Generic.List[object]
$usersRoot = [Microsoft.Win32.Registry]::Users
foreach ($sid in $usersRoot.GetSubKeyNames()) {
    if ($sid -notmatch '^S-1-(5-21|12-1)-' -or $sid -match '_Classes$') { continue }
    $acct = Resolve-SidAccount -Sid $sid -FallbackPath $null
    if (-not $acct) { continue }
    $sidToAccount[$sid] = $acct
    $loadedUsers.Add([pscustomobject]@{ Username = $acct; SID = $sid })
}
$scannedUsers = @($loadedUsers | ForEach-Object { $_.Username })

# ---- Fast -UserOnly path (GPO "At log on (any user)" as SYSTEM) ----
if ($UserOnly) {
    $swList = New-Object System.Collections.Generic.List[object]
    $appxOk = $false
    try {
        foreach ($lu in $loadedUsers) {
            (Read-UninstallKeyNet -RootKey $usersRoot -SubKeyPath "$($lu.SID)\Software\Microsoft\Windows\CurrentVersion\Uninstall" -Scope "user" -InstallUser $lu.Username -ArchHint "user" -Source "registry_hive") | ForEach-Object { $swList.Add($_) }
        }
        (Read-AppXPackages -SidToAccount $sidToAccount -FilterUsers $scannedUsers -Succeeded ([ref]$appxOk)) | ForEach-Object { $swList.Add($_) }
    } catch {
        $warnings.Add("User-only software scan failed: $($_.Exception.Message)")
    }

    $payload = [ordered]@{
        schema_version      = 1
        platform            = "windows"
        collector           = [ordered]@{
            name        = "win-ps1"
            version     = "0.4.1"
            run_context = "system_logon_task"
        }
        collected_at        = (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ")
        device_identity     = [ordered]@{
            hostname      = $hostname
            fqdn          = $fqdn
            domain        = $domain
            domain_joined = [bool](Get-Prop $cs "PartOfDomain")
            smbios_uuid   = (Get-OptionalString (Get-Prop $csp "UUID"))
            serial        = (Get-OptionalString (Get-Prop $bios "SerialNumber"))
            product_type  = [int]$prodType
            is_virtual      = $isVirtual
            hypervisor_host = $hypervisorHost
            vm_name         = $vmName
            manufacturer    = $mfg
            model         = $model
            sku           = (Get-OptionalString (Get-Prop $cs "SystemSKUNumber"))
        }
        software_scope_info = [ordered]@{
            machine = $false
            users   = $scannedUsers
            appx    = $appxOk
        }
        software            = $swList.ToArray()
        users               = [ordered]@{
            current_user = $currentUser
            profiles     = $null
        }
        collector_warnings  = $warnings.ToArray()
    }

    $json = $payload | ConvertTo-Json -Depth 6 -Compress
    if ($DryRun) { Write-Output $json; exit 0 }
    if ([string]::IsNullOrWhiteSpace($Token)) { exit 0 }
    [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
    Invoke-RestMethod -Method Post -Uri $Endpoint -Headers @{ Authorization = "Bearer $Token" } -ContentType "application/json; charset=utf-8" -Body ([System.Text.Encoding]::UTF8.GetBytes($json)) -TimeoutSec $TimeoutSeconds | Out-Null
    exit 0
}

# ---- Full Inventory Path ----
$cpu = $null
try { $cpu = Get-CimInstance -ClassName Win32_Processor -ErrorAction SilentlyContinue | Select-Object -First 1 } catch {}

$secureBoot = $null
$bootMode = $null
try {
    $secureBoot = [bool](Confirm-SecureBootUEFI -ErrorAction Stop)
    $bootMode = "UEFI"
} catch {
    if ($_.Exception.Message -match "not supported on this platform") { $bootMode = "Legacy BIOS" }
}

$licStatus = $null
$licChannel = $null
if (-not $SkipLicense) {
    $osBuildNow = Get-OptionalString (Get-Prop $os "BuildNumber")
    $licCacheDir = Join-Path $env:ProgramData "NetGather"
    $licCachePath = Join-Path $licCacheDir "license.json"
    $licCached = $false
    if (-not $RefreshLicense -and (Test-Path -LiteralPath $licCachePath)) {
        try {
            $cObj = Get-Content -LiteralPath $licCachePath -Raw | ConvertFrom-Json
            $ageDays = ((Get-Date).ToUniversalTime() - [datetime](Get-Prop $cObj "checked_at")).TotalDays
            if ($ageDays -lt 7 -and (Get-OptionalString (Get-Prop $cObj "build")) -eq $osBuildNow) {
                $licStatus = Get-OptionalString (Get-Prop $cObj "status")
                $licChannel = Get-OptionalString (Get-Prop $cObj "channel")
                $licCached = $true
            }
        } catch {}
    }
    if (-not $licCached) {
        try {
            # SoftwareLicensingProduct wakes sppsvc and is slow (~15-20s on Server); cached 7d per OS build.
            $lic = Get-CimInstance -ClassName SoftwareLicensingProduct -Filter "PartialProductKey IS NOT NULL AND ApplicationID = '55c92734-d682-4d71-983e-d6ec3f16059f'" -Property LicenseStatus,ProductKeyChannel -ErrorAction Stop | Select-Object -First 1
            if ($null -ne $lic) {
                $ls = Get-Prop $lic "LicenseStatus"
                $licStatus = switch ($ls) {
                    1 { "Licensed" }
                    2 { "OOBGrace" }
                    5 { "Notification" }
                    default { "Unlicensed ($ls)" }
                }
                $licChannel = Get-OptionalString (Get-Prop $lic "ProductKeyChannel")
            }
            try {
                if (-not (Test-Path -LiteralPath $licCacheDir)) { New-Item -ItemType Directory -Path $licCacheDir -Force | Out-Null }
                ([ordered]@{
                    build      = $osBuildNow
                    status     = $licStatus
                    channel    = $licChannel
                    checked_at = (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ")
                } | ConvertTo-Json -Compress) | Set-Content -LiteralPath $licCachePath -Encoding UTF8 -ErrorAction SilentlyContinue
            } catch {}
        } catch {
            $warnings.Add("License query failed")
        }
    }
}

$dimms = $null
try {
    $dimms = @(Get-CimInstance -ClassName Win32_PhysicalMemory -ErrorAction Stop | ForEach-Object {
        [ordered]@{
            slot           = (Get-OptionalString (Get-Prop $_ "DeviceLocator"))
            capacity_bytes = [int64](Get-Prop $_ "Capacity")
            manufacturer   = (Get-OptionalString (Get-Prop $_ "Manufacturer"))
            part_number    = (Get-OptionalString (Get-Prop $_ "PartNumber"))
        }
    })
} catch { $warnings.Add("DIMM query failed") }

$disks = $null
try {
    $disks = @(Get-PhysicalDisk -ErrorAction Stop | ForEach-Object {
        [ordered]@{
            index         = [int](Get-Prop $_ "DeviceId")
            model         = (Get-OptionalString (Get-Prop $_ "FriendlyName"))
            serial        = (Get-OptionalString (Get-Prop $_ "SerialNumber"))
            media_type    = (Get-OptionalString (Get-Prop $_ "MediaType"))
            size_bytes    = [int64](Get-Prop $_ "Size")
            health_status = (Get-OptionalString (Get-Prop $_ "HealthStatus"))
        }
    })
} catch { $warnings.Add("Physical disk query failed") }

$volumes = $null
try {
    $volumes = @(Get-CimInstance -ClassName Win32_LogicalDisk -Filter "DriveType = 3" -ErrorAction Stop | ForEach-Object {
        [ordered]@{
            disk_index  = $null
            mount_point = (Get-OptionalString (Get-Prop $_ "DeviceID"))
            label       = (Get-OptionalString (Get-Prop $_ "VolumeName"))
            filesystem  = (Get-OptionalString (Get-Prop $_ "FileSystem"))
            size_bytes  = [int64](Get-Prop $_ "Size")
            free_bytes  = [int64](Get-Prop $_ "FreeSpace")
        }
    })
} catch { $warnings.Add("Volume query failed") }

# ---- Time Sync + Clock Offset Measurement ----
$tzId = $null
$tzOffsetMin = $null
try {
    $tz = Get-TimeZone -ErrorAction Stop
    $tzId = Get-OptionalString (Get-Prop $tz "Id")
    $tzOffsetMin = [int]($tz.GetUtcOffset((Get-Date)).TotalMinutes)
} catch { $warnings.Add("Time zone query failed") }

$timeSource = $null
$timeSyncOk = $null
$timeOffsetMs = $null
try {
    $w32 = (w32tm /query /status 2>$null) -join "`n"
    if ($w32 -match "Source:\s*(.+)") { $timeSource = $matches[1].Trim() }
    if ($w32 -match "Leap Indicator:\s*(\d+)") { $timeSyncOk = ([int]$matches[1] -ne 3) }

    $stripTarget = $null
    if ($timeSource -and $timeSource -notmatch "Local CMOS Clock|Free-running") {
        $stripTarget = ($timeSource -split '[,\s]')[0]
    } elseif ($domain) {
        $stripTarget = $domain
    }
    if ($stripTarget) {
        $stripOut = (w32tm /stripchart /computer:$stripTarget /samples:1 /dataonly 2>$null) -join "`n"
        if ($stripOut -match '([+-]?\d+(?:\.\d+)?)s\b') {
            $timeOffsetMs = [math]::Round(([double]$matches[1]) * 1000.0, 2)
        }
    }
} catch { $warnings.Add("w32tm query failed") }

# ---- Network (single batched query per source instead of per-adapter WMI calls) ----
$nics = $null
try {
    $nicList = New-Object System.Collections.Generic.List[object]
    $allAdapters = @(Get-NetAdapter -IncludeHidden:$false -ErrorAction Stop)
    $ipCfgByIdx = @{}
    Get-NetIPConfiguration -ErrorAction SilentlyContinue | ForEach-Object {
        $idx = Get-Prop $_ "InterfaceIndex"
        if ($null -ne $idx) { $ipCfgByIdx[[int]$idx] = $_ }
    }
    $wmiByIdx = @{}
    Get-CimInstance -ClassName Win32_NetworkAdapterConfiguration -Property InterfaceIndex,DHCPServer,DNSDomain -ErrorAction SilentlyContinue | ForEach-Object {
        $idx = Get-Prop $_ "InterfaceIndex"
        if ($null -ne $idx) { $wmiByIdx[[int]$idx] = $_ }
    }

    foreach ($na in $allAdapters) {
        $ifIdx = [int](Get-Prop $na "ifIndex")
        $ipCfg = if ($ipCfgByIdx.ContainsKey($ifIdx)) { $ipCfgByIdx[$ifIdx] } else { $null }
        $wmiNic = if ($wmiByIdx.ContainsKey($ifIdx)) { $wmiByIdx[$ifIdx] } else { $null }

        $v4 = @(); $v6 = @(); $gw = $null; $dns = @(); $dhcp = $null; $dnsSuffix = $null
        if ($null -ne $ipCfg) {
            $v4Objs = Get-Prop $ipCfg "IPv4Address"
            if ($null -ne $v4Objs) { $v4 = @($v4Objs | ForEach-Object { "$($_.IPAddress)/$($_.PrefixLength)" }) }
            $v6Objs = Get-Prop $ipCfg "IPv6Address"
            if ($null -ne $v6Objs) { $v6 = @($v6Objs | ForEach-Object { "$($_.IPAddress)/$($_.PrefixLength)" }) }
            $gwObjs = Get-Prop $ipCfg "IPv4DefaultGateway"
            if ($null -ne $gwObjs -and @($gwObjs).Count -gt 0) { $gw = Get-OptionalString (@($gwObjs)[0].NextHop) }
            $dnsObjs = Get-Prop $ipCfg "DNSServer"
            if ($null -ne $dnsObjs) { $dns = @($dnsObjs | ForEach-Object { Get-Prop $_ "ServerAddresses" } | Where-Object { $_ }) }
        }
        if ($null -ne $wmiNic) {
            $dhcp = Get-OptionalString (Get-Prop $wmiNic "DHCPServer")
            $dnsSuffix = Get-OptionalString (Get-Prop $wmiNic "DNSDomain")
        }

        $linkSpeedRaw = Get-OptionalString (Get-Prop $na "LinkSpeed")
        $speedMbps = $null
        if ($linkSpeedRaw -and $linkSpeedRaw -match '([\d\.]+)\s*(Gbps|Mbps)') {
            $n = [double]$matches[1]
            $speedMbps = if ($matches[2] -eq "Gbps") { [int]($n * 1000) } else { [int]$n }
        }
        $nicList.Add([ordered]@{
            name            = (Get-OptionalString (Get-Prop $na "InterfaceDescription"))
            mac             = (Get-OptionalString (Get-Prop $na "MacAddress"))
            adapter_type    = $null
            is_virtual      = [bool](Get-Prop $na "Virtual")
            link_up         = ((Get-OptionalString (Get-Prop $na "Status")) -eq "Up")
            link_speed_mbps = $speedMbps
            ipv4            = $v4
            ipv6            = $v6
            gateway         = $gw
            dhcp_server     = $dhcp
            dns_servers     = $dns
            dns_domain      = $dnsSuffix
        })
    }
    $nics = $nicList.ToArray()
} catch { $warnings.Add("Network query failed: $($_.Exception.Message)") }

# ---- Updates ----
$updates = $null
try {
    $updates = @(Get-HotFix -ErrorAction Stop | Sort-Object InstalledOn -Descending | Select-Object -First 40 | ForEach-Object {
        $d = $null
        $io = Get-Prop $_ "InstalledOn"
        if ($null -ne $io) {
            try { $d = ([datetime]$io).ToString("yyyy-MM-dd") } catch {}
        }
        [ordered]@{
            kb_id        = (Get-OptionalString (Get-Prop $_ "HotFixID"))
            installed_on = $d
        }
    })
} catch { $warnings.Add("Windows update query failed") }

# ---- Users & Profiles ----
# Win32_UserProfile.LastUseTime is frequently bulk-updated across every profile by Windows
# Update / Defender / ProfSvc. Prefer real interactive/RDP logon events from TS-LSM/Operational
# (enabled by default on Windows 10/11 and Server 2016-2025), supplement with Security 4624,
# and drop bulk-clustered LastUseTime values in favor of profile folder LastWriteTime.
$logonCounts = @{}
$lastLogonAt = @{}
$cutoff14d = (Get-Date).ToUniversalTime().AddDays(-14)

$lsmCounts = @{}
try {
    $ms90d = 90L * 86400L * 1000L
    $lsmXPath = "*[System[(EventID=21 or EventID=25) and TimeCreated[timediff(@SystemTime) <= $ms90d]]]"
    Get-WinEvent -LogName "Microsoft-Windows-TerminalServices-LocalSessionManager/Operational" -FilterXPath $lsmXPath -MaxEvents 500 -ErrorAction Stop | ForEach-Object {
        $props = $_.Properties
        if ($props.Count -ge 1) {
            $u = ([string]$props[0].Value).Trim()
            if (-not $u -or $u -match '\$$' -or $u -match '^(SYSTEM|LOCAL SERVICE|NETWORK SERVICE|UMFD-|DWM-)') { return }
            $ts = $_.TimeCreated.ToUniversalTime()
            if (-not $lastLogonAt.ContainsKey($u) -or $ts -gt $lastLogonAt[$u]) {
                $lastLogonAt[$u] = $ts
            }
            if ($ts -ge $cutoff14d) {
                if ($lsmCounts.ContainsKey($u)) { $lsmCounts[$u]++ } else { $lsmCounts[$u] = 1 }
            }
        }
    }
} catch {
    $warnings.Add("Unable to read TS-LSM logon events")
}

$secCounts = @{}
try {
    $msWindow = 14L * 86400L * 1000L
    $xpath = "*[System[(EventID=4624) and TimeCreated[timediff(@SystemTime) <= $msWindow]] and EventData[Data[@Name='LogonType']='2' or Data[@Name='LogonType']='10' or Data[@Name='LogonType']='11']]"
    Get-WinEvent -LogName Security -FilterXPath $xpath -MaxEvents 500 -ErrorAction Stop | ForEach-Object {
        # Event 4624 EventData order: [5]=TargetUserName, [6]=TargetDomainName
        $props = $_.Properties
        if ($props.Count -gt 6) {
            $u = [string]$props[5].Value
            $dom = [string]$props[6].Value
            if ($u -and $u -notmatch '\$$' -and $u -notmatch '^(SYSTEM|LOCAL SERVICE|NETWORK SERVICE|UMFD-|DWM-)') {
                $full = if ($dom) { "$dom\$u" } else { $u }
                $ts = $_.TimeCreated.ToUniversalTime()
                if (-not $lastLogonAt.ContainsKey($full) -or $ts -gt $lastLogonAt[$full]) {
                    $lastLogonAt[$full] = $ts
                }
                if ($secCounts.ContainsKey($full)) { $secCounts[$full]++ } else { $secCounts[$full] = 1 }
            }
        }
    }
} catch {
    $warnings.Add("Unable to read Security logon events")
}

# Build case-insensitive merged maps (take max count across sources to avoid double-counting).
$logonByLower = @{}
foreach ($k in $lastLogonAt.Keys) {
    $lk = $k.ToLowerInvariant()
    if (-not $logonByLower.ContainsKey($lk) -or $lastLogonAt[$k] -gt $logonByLower[$lk]) {
        $logonByLower[$lk] = $lastLogonAt[$k]
    }
}
foreach ($k in ($lsmCounts.Keys + $secCounts.Keys)) {
    $lk = $k.ToLowerInvariant()
    $c1 = if ($lsmCounts.ContainsKey($k)) { $lsmCounts[$k] } else { 0 }
    $c2 = if ($secCounts.ContainsKey($k)) { $secCounts[$k] } else { 0 }
    $m = [Math]::Max($c1, $c2)
    if (-not $logonCounts.ContainsKey($lk) -or $m -gt $logonCounts[$lk]) {
        $logonCounts[$lk] = $m
    }
}

$profiles = $null
try {
    $rawProfs = New-Object System.Collections.Generic.List[object]
    Get-CimInstance -ClassName Win32_UserProfile -Filter "Special = FALSE" -Property SID,LocalPath,LastUseTime -ErrorAction Stop | ForEach-Object {
        $sid = Get-OptionalString (Get-Prop $_ "SID")
        $path = Get-OptionalString (Get-Prop $_ "LocalPath")
        # Keep real local/domain (S-1-5-21-*) and Entra ID (S-1-12-1-*) user accounts;
        # skip IIS APPPOOL (S-1-5-82) and NT SERVICE (S-1-5-80).
        if (-not $sid -or -not $path -or $sid -notmatch '^S-1-(5-21|12-1)-') { return }
        $acct = Resolve-SidAccount -Sid $sid -FallbackPath $path
        if (-not $acct) { return }
        $lastWriteDt = $null
        if (Test-Path -LiteralPath $path) {
            try { $lastWriteDt = (Get-Item -LiteralPath $path).LastWriteTime.ToUniversalTime() } catch {}
        }
        $lastUseDt = $null
        $rawUse = Get-Prop $_ "LastUseTime"
        if ($null -ne $rawUse) {
            try { $lastUseDt = ([datetime]$rawUse).ToUniversalTime() } catch {}
        }
        $rawProfs.Add([ordered]@{
            acct        = $acct
            sid         = $sid
            lastUseDt   = $lastUseDt
            lastWriteDt = $lastWriteDt
        })
        if (-not $sidToAccount.ContainsKey($sid)) { $sidToAccount[$sid] = $acct }
    }

    # Detect bulk-touched LastUseTime clusters (>= 3 profiles within 120 seconds of each other).
    $bulkFlags = @{}
    for ($i = 0; $i -lt $rawProfs.Count; $i++) {
        $t = $rawProfs[$i].lastUseDt
        if ($null -eq $t) { continue }
        $near = 0
        for ($j = 0; $j -lt $rawProfs.Count; $j++) {
            $tj = $rawProfs[$j].lastUseDt
            if ($null -eq $tj) { continue }
            if ([Math]::Abs(($t - $tj).TotalSeconds) -le 120) { $near++ }
        }
        if ($near -ge 3) { $bulkFlags[$i] = $true }
    }

    $profList = New-Object System.Collections.Generic.List[object]
    for ($i = 0; $i -lt $rawProfs.Count; $i++) {
        $rp = $rawProfs[$i]
        $lacct = $rp.acct.ToLowerInvariant()
        $cnt = if ($logonCounts.ContainsKey($lacct)) { $logonCounts[$lacct] } else { 0 }
        $bestUse = $null
        if ($logonByLower.ContainsKey($lacct)) {
            $bestUse = Format-UtcIso $logonByLower[$lacct]
        } elseif ($null -ne $rp.lastUseDt -and -not $bulkFlags.ContainsKey($i)) {
            $bestUse = Format-UtcIso $rp.lastUseDt
        } elseif ($null -ne $rp.lastWriteDt) {
            $bestUse = Format-UtcIso $rp.lastWriteDt
        }

        $profList.Add([ordered]@{
            username              = $rp.acct
            sid                   = $rp.sid
            last_use_at           = $bestUse
            last_profile_write_at = (Format-UtcIso $rp.lastWriteDt)
            recent_logon_count    = $cnt
        })
    }
    $profiles = $profList.ToArray()
} catch { $warnings.Add("User profile query failed") }

# ---- Software (Machine + Loaded HKU + All-Users AppX; zero offline hive mounts) ----
$software = $null
$appxOk = $false
try {
    $swList = New-Object System.Collections.Generic.List[object]
    $hklm64 = [Microsoft.Win32.RegistryKey]::OpenBaseKey([Microsoft.Win32.RegistryHive]::LocalMachine, [Microsoft.Win32.RegistryView]::Registry64)
    $hklm32 = [Microsoft.Win32.RegistryKey]::OpenBaseKey([Microsoft.Win32.RegistryHive]::LocalMachine, [Microsoft.Win32.RegistryView]::Registry32)
    try {
        (Read-UninstallKeyNet -RootKey $hklm64 -SubKeyPath "SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall" -Scope "machine" -InstallUser $null -ArchHint "x64" -Source "registry") | ForEach-Object { $swList.Add($_) }
        (Read-UninstallKeyNet -RootKey $hklm32 -SubKeyPath "SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall" -Scope "machine" -InstallUser $null -ArchHint "x86-reg" -Source "registry") | ForEach-Object { $swList.Add($_) }
    } finally {
        if ($null -ne $hklm64) { $hklm64.Dispose() }
        if ($null -ne $hklm32) { $hklm32.Dispose() }
    }

    foreach ($lu in $loadedUsers) {
        (Read-UninstallKeyNet -RootKey $usersRoot -SubKeyPath "$($lu.SID)\Software\Microsoft\Windows\CurrentVersion\Uninstall" -Scope "user" -InstallUser $lu.Username -ArchHint "user" -Source "registry_hive") | ForEach-Object { $swList.Add($_) }
    }

    (Read-AppXPackages -SidToAccount $sidToAccount -FilterUsers $null -Succeeded ([ref]$appxOk)) | ForEach-Object { $swList.Add($_) }
    $software = $swList.ToArray()
} catch { $warnings.Add("Software inventory failed: $($_.Exception.Message)") }

$printers = $null
try {
    $printers = @(Get-CimInstance -ClassName Win32_Printer -ErrorAction Stop | ForEach-Object { Get-OptionalString (Get-Prop $_ "Name") } | Where-Object { $_ })
} catch { $warnings.Add("Printer query failed") }

$osVersion = $null
$osKey = $null
try {
    $osKey = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey("SOFTWARE\Microsoft\Windows NT\CurrentVersion", $false)
    if ($null -ne $osKey) {
        $osVersion = Get-OptionalString ($osKey.GetValue("DisplayVersion", $null))
        if (-not $osVersion) { $osVersion = Get-OptionalString ($osKey.GetValue("ReleaseId", $null)) }
    }
} finally {
    if ($null -ne $osKey) { $osKey.Dispose() }
}

$payload = [ordered]@{
    schema_version      = 1
    platform            = "windows"
    collector           = [ordered]@{
        name        = "win-ps1"
        version     = "0.4.1"
        run_context = "system_scheduled_task"
    }
    collected_at        = (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ")
    device_identity     = [ordered]@{
        hostname      = $hostname
        fqdn          = $fqdn
        domain        = $domain
        domain_joined = [bool](Get-Prop $cs "PartOfDomain")
        smbios_uuid   = (Get-OptionalString (Get-Prop $csp "UUID"))
        serial        = (Get-OptionalString (Get-Prop $bios "SerialNumber"))
        product_type  = [int]$prodType
        is_virtual      = $isVirtual
        hypervisor_host = $hypervisorHost
        vm_name         = $vmName
        manufacturer    = $mfg
        model         = $model
        sku           = (Get-OptionalString (Get-Prop $cs "SystemSKUNumber"))
    }
    hardware            = [ordered]@{
        bios_version = (Get-OptionalString (Get-Prop $bios "SMBIOSBIOSVersion"))
        cpu_model    = (Get-OptionalString (Get-Prop $cpu "Name"))
        cpu_cores    = [int](Get-Prop $cpu "NumberOfCores")
        cpu_threads  = [int](Get-Prop $cpu "NumberOfLogicalProcessors")
        ram_bytes    = [int64](Get-Prop $cs "TotalPhysicalMemory")
        dimms        = $dimms
        disks        = $disks
        volumes      = $volumes
    }
    os                  = [ordered]@{
        name            = (Get-OptionalString (Get-Prop $os "Caption"))
        version         = $osVersion
        build           = (Get-OptionalString (Get-Prop $os "BuildNumber"))
        arch            = (Get-OptionalString (Get-Prop $os "OSArchitecture"))
        boot_mode       = $bootMode
        secure_boot     = $secureBoot
        license_status  = $licStatus
        license_channel = $licChannel
        last_boot_at    = (Format-UtcIso (Get-Prop $os "LastBootUpTime"))
    }
    time                = [ordered]@{
        timezone           = $tzId
        utc_offset_minutes = $tzOffsetMin
        source             = $timeSource
        offset_ms          = $timeOffsetMs
        sync_ok            = $timeSyncOk
    }
    network             = $nics
    updates             = $updates
    software            = $software
    software_scope_info = [ordered]@{
        machine = $true
        users   = $scannedUsers
        appx    = $appxOk
    }
    users               = [ordered]@{
        current_user = $currentUser
        profiles     = $profiles
    }
    printers            = $printers
    displays            = @()
    collector_warnings  = $warnings.ToArray()
}

$json = $payload | ConvertTo-Json -Depth 6 -Compress
if ($DryRun) { Write-Output $json; exit 0 }
if ([string]::IsNullOrWhiteSpace($Token)) { exit 0 }

[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
Invoke-RestMethod -Method Post -Uri $Endpoint -Headers @{ Authorization = "Bearer $Token" } -ContentType "application/json; charset=utf-8" -Body ([System.Text.Encoding]::UTF8.GetBytes($json)) -TimeoutSec $TimeoutSeconds | Out-Null
