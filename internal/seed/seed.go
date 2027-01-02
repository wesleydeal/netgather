package seed

import (
	"context"
	"database/sql"
	"time"

	"github.com/wesleydeal/netgather/internal/ingest"
)

// SeedSynthetic populates an empty database with synthetic devices and subnets for local development.
func SeedSynthetic(ctx context.Context, db *sql.DB, svc *ingest.Service) error {
	var count int
	if err := db.QueryRowContext(ctx, `SELECT COUNT(1) FROM devices`).Scan(&count); err != nil {
		return err
	}
	if count > 0 {
		return nil
	}

	subnets := []struct {
		cidr, vlan, bldg, label string
	}{
		{"10.10.1.0/24", "10", "Data Center", "Core Servers"},
		{"10.10.20.0/24", "20", "High School", "HS Labs"},
		{"10.10.22.0/24", "22", "High School", "HS Staff"},
		{"10.10.28.0/22", "28", "High School", "HS Signage"},
		{"10.10.30.0/24", "30", "Middle School", "MS Staff"},
		{"10.10.40.0/24", "40", "Elementary", "ES Admin"},
	}
	for _, s := range subnets {
		_, _ = db.ExecContext(ctx, `INSERT OR IGNORE INTO subnets (cidr, vlan, building, label) VALUES (?, ?, ?, ?)`,
			s.cidr, s.vlan, s.bldg, s.label)
	}

	now := time.Now().UTC()
	bTrue := true
	bFalse := false
	okTrue := true
	okFalse := false
	ms9 := 9.4
	ms96 := 96.8
	ms2 := 2.1
	ms412 := 412.5
	spd1000 := 1000
	d0 := 0

	payloads := []*ingest.Payload{
		{
			SchemaVersion: 1, Platform: "windows",
			Collector:      ingest.CollectorInfo{Name: "win-ps1", Version: "0.1.0", RunContext: "system_scheduled_task"},
			CollectedAt:    now.Add(-6 * time.Minute).Format(time.RFC3339),
			DeviceIdentity: ingest.DeviceIdentity{Hostname: "HS-LAB-01", FQDN: "HS-LAB-01.example.local", Domain: "example.local", DomainJoined: true, SMBIOSUUID: "4c4c4544-0001-3010-8034-c2c04f323301", Serial: "EX-7000-011", ProductType: 1, Manufacturer: "ExampleCorp", Model: "OptiBox 7000 SFF"},
			Hardware: ingest.Hardware{
				BIOSVersion: "1.14.0", CPUModel: "Intel Core i5-12500", CPUCores: 6, CPUThreads: 12, RAMBytes: 16 << 30,
				DIMMs:   []ingest.DIMM{{Slot: "DIMM1", CapacityBytes: 8 << 30, Manufacturer: "ExampleMem", PartNumber: "EM8G-DDR4"}, {Slot: "DIMM2", CapacityBytes: 8 << 30, Manufacturer: "ExampleMem", PartNumber: "EM8G-DDR4"}},
				Disks:   []ingest.Disk{{Index: 0, Model: "ExampleNVMe 512GB", Serial: "NVME-EX-01", MediaType: "SSD", SizeBytes: 512 << 30, HealthStatus: "Healthy"}},
				Volumes: []ingest.Volume{{DiskIndex: &d0, MountPoint: "C:", Label: "Windows", Filesystem: "NTFS", SizeBytes: 476 << 30, FreeBytes: 291 << 30}},
			},
			OS:      ingest.OSInfo{Name: "Microsoft Windows 11 Education", Version: "24H2", Build: "26100", Arch: "64-bit", BootMode: "UEFI", SecureBoot: &bTrue, LicenseStatus: "Licensed", LicenseChannel: "VOLUME_KMSCLIENT"},
			Time:    ingest.TimeInfo{Timezone: "Eastern Standard Time", Source: "dc01.example.local", OffsetMS: &ms9, SyncOK: &okTrue},
			Network: []ingest.NIC{{Name: "Ethernet", MAC: "02:00:00:10:20:41", AdapterType: "ethernet", LinkUp: true, LinkSpeedMbps: &spd1000, IPv4: []string{"10.10.20.41/24"}, Gateway: "10.10.20.1", DHCPServer: "10.10.1.10", DNSServers: []string{"10.10.1.10"}}},
			Updates: []ingest.Update{{KBID: "KB5049622", InstalledOn: now.AddDate(0, 0, -14).Format("2006-01-02")}},
			Software: []ingest.Software{
				{Name: "Google Chrome", Version: "131.0.6778.205", Publisher: "Google LLC", Arch: "x64", Scope: "machine"},
				{Name: "Microsoft 365 Apps", Version: "16.0.18324", Publisher: "Microsoft Corporation", Arch: "x64", Scope: "machine"},
				{Name: "Visual Studio Code", Version: "1.96.2", Publisher: "Microsoft Corporation", Arch: "x64", Scope: "user", InstallUser: `EXAMPLE\mchen`, Source: "registry_hive"},
				{Name: "Microsoft Visual C++ 2022 X64 Additional Runtime", Version: "14.42.34433", Publisher: "Microsoft Corporation", Arch: "x64", Scope: "machine"},
			},
			Users: ingest.UsersInfo{
				CurrentUser: `EXAMPLE\mchen`,
				Profiles: []ingest.Profile{
					{Username: `EXAMPLE\mchen`, LastUseAt: now.Add(-15 * time.Minute).Format(time.RFC3339), RecentLogonCount: 18},
					{Username: `EXAMPLE\rpatel`, LastUseAt: now.AddDate(0, 0, -6).Format(time.RFC3339), RecentLogonCount: 7},
					{Username: "LocalAdmin", LastUseAt: now.AddDate(0, 0, -28).Format(time.RFC3339), RecentLogonCount: 1},
				},
			},
		},
		{
			SchemaVersion: 1, Platform: "windows",
			Collector:      ingest.CollectorInfo{Name: "win-ps1", Version: "0.1.0", RunContext: "system_scheduled_task"},
			CollectedAt:    now.Add(-18 * time.Minute).Format(time.RFC3339),
			DeviceIdentity: ingest.DeviceIdentity{Hostname: "HS-WORKROOM-TV", FQDN: "HS-WORKROOM-TV.example.local", Domain: "example.local", DomainJoined: true, SMBIOSUUID: "4c4c4544-0002-3010-8034-c2c04f323302", Serial: "EX-M83-204", ProductType: 1, Manufacturer: "ExamplePC", Model: "MiniPC M83"},
			Hardware: ingest.Hardware{
				BIOSVersion: "1.185", CPUModel: "Intel Core i5-4590T", CPUCores: 4, CPUThreads: 4, RAMBytes: 8 << 30,
				Volumes: []ingest.Volume{{DiskIndex: &d0, MountPoint: "C:", Label: "Windows", Filesystem: "NTFS", SizeBytes: 256 << 30, FreeBytes: 205 << 30}},
			},
			OS:      ingest.OSInfo{Name: "Microsoft Windows 11 Education", Version: "21H2", Build: "22000", Arch: "64-bit", BootMode: "UEFI", SecureBoot: &bFalse, LicenseStatus: "Licensed", LicenseChannel: "RETAIL"},
			Time:    ingest.TimeInfo{Timezone: "Eastern Standard Time", Source: "Local CMOS Clock", OffsetMS: &ms96, SyncOK: &okTrue},
			Network: []ingest.NIC{{Name: "Ethernet", MAC: "02:00:00:10:28:76", AdapterType: "ethernet", LinkUp: true, LinkSpeedMbps: &spd1000, IPv4: []string{"10.10.28.176/22"}, Gateway: "10.10.28.1", DHCPServer: "10.10.1.10"}},
			Updates: []ingest.Update{{KBID: "KB5044280", InstalledOn: "2024-10-09"}},
			Software: []ingest.Software{
				{Name: "Google Chrome", Version: "129.0.6668.90", Publisher: "Google LLC", Arch: "x64", Scope: "machine"},
				{Name: "AirServer Universal", Version: "5.6.3", Publisher: "App Dynamic", Arch: "x64", Scope: "machine"},
				{Name: "SumatraPDF", Version: "3.4.6", Publisher: "Krzysztof Kowalczyk", Arch: "x64", Scope: "machine"},
			},
			Users: ingest.UsersInfo{
				CurrentUser: "signage",
				Profiles: []ingest.Profile{
					{Username: "signage", LastUseAt: now.Format(time.RFC3339), RecentLogonCount: 42},
					{Username: "LocalAdmin", LastUseAt: now.AddDate(0, 0, -14).Format(time.RFC3339), RecentLogonCount: 1},
				},
			},
		},
		{
			SchemaVersion: 1, Platform: "windows",
			Collector:      ingest.CollectorInfo{Name: "win-ps1", Version: "0.1.0", RunContext: "system_scheduled_task"},
			CollectedAt:    now.Add(-3 * time.Minute).Format(time.RFC3339),
			DeviceIdentity: ingest.DeviceIdentity{Hostname: "DC01", FQDN: "DC01.example.local", Domain: "example.local", DomainJoined: true, SMBIOSUUID: "4c4c4544-0003-3010-8034-c2c04f323303", Serial: "VM-DC01-001", ProductType: 2, IsVirtual: true, Manufacturer: "ExampleHV", Model: "Virtual Machine"},
			Hardware: ingest.Hardware{
				BIOSVersion: "UEFI-2.4", CPUModel: "vCPU Xeon", CPUCores: 4, CPUThreads: 4, RAMBytes: 16 << 30,
				Volumes: []ingest.Volume{{DiskIndex: &d0, MountPoint: "C:", Label: "OS", Filesystem: "NTFS", SizeBytes: 120 << 30, FreeBytes: 54 << 30}},
			},
			OS:       ingest.OSInfo{Name: "Microsoft Windows Server 2022", Version: "21H2", Build: "20348", Arch: "64-bit", BootMode: "UEFI", SecureBoot: &bTrue, LicenseStatus: "Licensed", LicenseChannel: "VOLUME"},
			Time:     ingest.TimeInfo{Timezone: "Eastern Standard Time", Source: "pool.ntp.org", OffsetMS: &ms2, SyncOK: &okTrue},
			Network:  []ingest.NIC{{Name: "Ethernet", MAC: "02:00:00:10:01:10", AdapterType: "ethernet", LinkUp: true, LinkSpeedMbps: &spd1000, IPv4: []string{"10.10.1.10/24"}, Gateway: "10.10.1.1"}},
			Updates:  []ingest.Update{{KBID: "KB5048663", InstalledOn: now.AddDate(0, 0, -16).Format("2006-01-02")}},
			Software: []ingest.Software{{Name: "7-Zip", Version: "24.08", Publisher: "Igor Pavlov", Arch: "x64", Scope: "machine"}},
			Users:    ingest.UsersInfo{Profiles: []ingest.Profile{{Username: `EXAMPLE\jdoe`, LastUseAt: now.AddDate(0, 0, -1).Format(time.RFC3339), RecentLogonCount: 4}}},
		},
		{
			SchemaVersion: 1, Platform: "windows",
			Collector:      ingest.CollectorInfo{Name: "win-ps1", Version: "0.1.0", RunContext: "system_scheduled_task"},
			CollectedAt:    now.Add(-15 * time.Minute).Format(time.RFC3339),
			DeviceIdentity: ingest.DeviceIdentity{Hostname: "APP-PRINT-01", FQDN: "APP-PRINT-01.example.local", Domain: "example.local", DomainJoined: true, SMBIOSUUID: "4c4c4544-0004-3010-8034-c2c04f323304", Serial: "VM-PRT-001", ProductType: 3, IsVirtual: true, Manufacturer: "ExampleHV", Model: "Virtual Machine"},
			Hardware: ingest.Hardware{
				BIOSVersion: "UEFI-2.4", CPUModel: "vCPU Xeon", CPUCores: 2, CPUThreads: 2, RAMBytes: 8 << 30,
				Volumes: []ingest.Volume{{DiskIndex: &d0, MountPoint: "C:", Label: "OS", Filesystem: "NTFS", SizeBytes: 80 << 30, FreeBytes: 10 << 30}},
			},
			OS:       ingest.OSInfo{Name: "Microsoft Windows Server 2019", Version: "1809", Build: "17763", Arch: "64-bit", BootMode: "UEFI", SecureBoot: &bFalse, LicenseStatus: "Licensed", LicenseChannel: "VOLUME"},
			Time:     ingest.TimeInfo{Timezone: "Eastern Standard Time", Source: "Local CMOS Clock", OffsetMS: &ms412, SyncOK: &okFalse},
			Network:  []ingest.NIC{{Name: "Ethernet", MAC: "02:00:00:10:01:31", AdapterType: "ethernet", LinkUp: true, LinkSpeedMbps: &spd1000, IPv4: []string{"10.10.1.31/24"}, Gateway: "10.10.1.1"}},
			Updates:  []ingest.Update{{KBID: "KB5044277", InstalledOn: now.AddDate(0, 0, -105).Format("2006-01-02")}},
			Software: []ingest.Software{{Name: "7-Zip", Version: "23.01", Publisher: "Igor Pavlov", Arch: "x64", Scope: "machine"}},
			Users:    ingest.UsersInfo{Profiles: []ingest.Profile{{Username: `EXAMPLE\jdoe`, LastUseAt: now.AddDate(0, 0, -12).Format(time.RFC3339), RecentLogonCount: 2}}},
		},
		{
			SchemaVersion: 1, Platform: "windows",
			Collector:      ingest.CollectorInfo{Name: "win-ps1", Version: "0.1.0", RunContext: "system_scheduled_task"},
			CollectedAt:    now.AddDate(0, 0, -10).Format(time.RFC3339),
			DeviceIdentity: ingest.DeviceIdentity{Hostname: "ES-FRONT-01", FQDN: "ES-FRONT-01.example.local", Domain: "example.local", DomainJoined: true, SMBIOSUUID: "4c4c4544-0005-3010-8034-c2c04f323305", Serial: "EX-5080-012", ProductType: 1, Manufacturer: "ExampleCorp", Model: "OptiBox 5080 SFF"},
			Hardware: ingest.Hardware{
				BIOSVersion: "1.12.0", CPUModel: "Intel Core i3-10105", CPUCores: 4, CPUThreads: 8, RAMBytes: 8 << 30,
				Volumes: []ingest.Volume{{DiskIndex: &d0, MountPoint: "C:", Label: "Windows", Filesystem: "NTFS", SizeBytes: 238 << 30, FreeBytes: 141 << 30}},
			},
			OS:      ingest.OSInfo{Name: "Microsoft Windows 10 Enterprise", Version: "22H2", Build: "19045", Arch: "64-bit", BootMode: "UEFI", SecureBoot: &bFalse, LicenseStatus: "Licensed", LicenseChannel: "VOLUME_KMSCLIENT"},
			Time:    ingest.TimeInfo{Timezone: "Eastern Standard Time", Source: "dc01.example.local", OffsetMS: &ms9, SyncOK: &okTrue},
			Network: []ingest.NIC{{Name: "Ethernet", MAC: "02:00:00:10:40:22", AdapterType: "ethernet", LinkUp: true, LinkSpeedMbps: &spd1000, IPv4: []string{"10.10.40.22/24"}, Gateway: "10.10.40.1"}},
			Updates: []ingest.Update{{KBID: "KB5046613", InstalledOn: now.AddDate(0, 0, -45).Format("2006-01-02")}},
			Software: []ingest.Software{
				{Name: "Google Chrome", Version: "130.0.6723.117", Publisher: "Google LLC", Arch: "x64", Scope: "machine"},
				{Name: "SumatraPDF", Version: "3.4.6", Publisher: "Krzysztof Kowalczyk", Arch: "x64", Scope: "machine"},
			},
			Users: ingest.UsersInfo{Profiles: []ingest.Profile{{Username: `EXAMPLE\adavis`, LastUseAt: now.AddDate(0, 0, -10).Format(time.RFC3339), RecentLogonCount: 22}}},
		},
	}

	for _, p := range payloads {
		if _, err := svc.Process(ctx, p, now); err != nil {
			return err
		}
	}
	return nil
}
