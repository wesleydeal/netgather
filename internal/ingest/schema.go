package ingest

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"sort"
	"strings"
	"time"
)

const SupportedSchemaVersion = 1

var nonHexRE = regexp.MustCompile(`[^0-9a-fA-F]`)

// ValidationError marks caller-supplied payload errors (mapped to HTTP 400).
type ValidationError struct {
	Msg string
}

func (e ValidationError) Error() string { return e.Msg }

func validationErr(format string, args ...any) error {
	return ValidationError{Msg: fmt.Sprintf(format, args...)}
}

// IdentityConflictError marks ambiguous/conflicting hardware identities quarantined for review.
type IdentityConflictError struct {
	Reason string
}

func (e IdentityConflictError) Error() string { return e.Reason }

type SoftwareScopeInfo struct {
	Machine bool     `json:"machine"`
	Users   []string `json:"users"`
	AppX    bool     `json:"appx"`
}

type Payload struct {
	SchemaVersion     int                `json:"schema_version"`
	Platform          string             `json:"platform"`
	Collector         CollectorInfo      `json:"collector"`
	CollectedAt       string             `json:"collected_at"`
	DeviceIdentity    DeviceIdentity     `json:"device_identity"`
	Hardware          Hardware           `json:"hardware"`
	OS                OSInfo             `json:"os"`
	Time              TimeInfo           `json:"time"`
	Network           []NIC              `json:"network"`
	Updates           []Update           `json:"updates"`
	Software          []Software         `json:"software"`
	SoftwareScopeInfo *SoftwareScopeInfo `json:"software_scope_info"`
	Users             UsersInfo          `json:"users"`
	HostedVMs         []HostedVM         `json:"hosted_vms"`
	Printers          []string           `json:"printers"`
	Displays          []any              `json:"displays"`
	CollectorWarnings []string           `json:"collector_warnings"`
}

// HostedVM lets hypervisor hosts (e.g. Proxmox VE) declare guest UUIDs so NetGather
// links guests automatically even when the guest cannot query its hypervisor hostname.
type HostedVM struct {
	SMBIOSUUID string `json:"smbios_uuid"`
	VMName     string `json:"vm_name"`
	GuestKind  string `json:"guest_kind"` // "qemu" or "lxc"
}

type CollectorInfo struct {
	Name       string `json:"name"`
	Version    string `json:"version"`
	RunContext string `json:"run_context"`
}

type DeviceIdentity struct {
	Hostname     string `json:"hostname"`
	FQDN         string `json:"fqdn"`
	Domain       string `json:"domain"`
	DomainJoined bool   `json:"domain_joined"`
	SMBIOSUUID   string `json:"smbios_uuid"`
	Serial       string `json:"serial"`
	ProductType  int    `json:"product_type"`
	IsVirtual      bool   `json:"is_virtual"`
	HypervisorHost string `json:"hypervisor_host"`
	HypervisorKind string `json:"hypervisor_kind"`
	VMName         string `json:"vm_name"`
	Manufacturer   string `json:"manufacturer"`
	Model        string `json:"model"`
	SKU          string `json:"sku"`
}

type Hardware struct {
	BIOSVersion string   `json:"bios_version"`
	CPUModel    string   `json:"cpu_model"`
	CPUCores    int      `json:"cpu_cores"`
	CPUThreads  int      `json:"cpu_threads"`
	RAMBytes    int64    `json:"ram_bytes"`
	DIMMs       []DIMM   `json:"dimms"`
	Disks       []Disk   `json:"disks"`
	Volumes     []Volume `json:"volumes"`
}

type DIMM struct {
	Slot          string `json:"slot"`
	CapacityBytes int64  `json:"capacity_bytes"`
	Manufacturer  string `json:"manufacturer"`
	PartNumber    string `json:"part_number"`
}

type Disk struct {
	Index        int    `json:"index"`
	Model        string `json:"model"`
	Serial       string `json:"serial"`
	MediaType    string `json:"media_type"`
	SizeBytes    int64  `json:"size_bytes"`
	HealthStatus string `json:"health_status"`
}

type Volume struct {
	DiskIndex  *int   `json:"disk_index"`
	MountPoint string `json:"mount_point"`
	Label      string `json:"label"`
	Filesystem string `json:"filesystem"`
	SizeBytes  int64  `json:"size_bytes"`
	FreeBytes  int64  `json:"free_bytes"`
}

type OSInfo struct {
	Name           string `json:"name"`
	Version        string `json:"version"`
	Build          string `json:"build"`
	Arch           string `json:"arch"`
	BootMode       string `json:"boot_mode"`
	SecureBoot     *bool  `json:"secure_boot"`
	LicenseStatus  string `json:"license_status"`
	LicenseChannel string `json:"license_channel"`
	LastBootAt     string `json:"last_boot_at"`
}

type TimeInfo struct {
	Timezone         string   `json:"timezone"`
	UTCOffsetMinutes *int     `json:"utc_offset_minutes"`
	Source           string   `json:"source"`
	LeapIndicator    *int     `json:"leap_indicator"`
	Stratum          *int     `json:"stratum"`
	OffsetMS         *float64 `json:"offset_ms"`
	SyncOK           *bool    `json:"sync_ok"`
}

type NIC struct {
	Name          string   `json:"name"`
	MAC           string   `json:"mac"`
	AdapterType   string   `json:"adapter_type"`
	IsVirtual     bool     `json:"is_virtual"`
	LinkUp        bool     `json:"link_up"`
	LinkSpeedMbps *int     `json:"link_speed_mbps"`
	IPv4          []string `json:"ipv4"`
	IPv6          []string `json:"ipv6"`
	Gateway       string   `json:"gateway"`
	DHCPServer    string   `json:"dhcp_server"`
	DNSServers    []string `json:"dns_servers"`
	DNSDomain     string   `json:"dns_domain"`
}

type Update struct {
	KBID        string `json:"kb_id"`
	InstalledOn string `json:"installed_on"`
}

type Software struct {
	Name        string `json:"name"`
	Version     string `json:"version"`
	Publisher   string `json:"publisher"`
	Arch        string `json:"arch"`
	Scope       string `json:"scope"`
	InstallUser string `json:"install_user"`
	InstallDate string `json:"install_date"`
	Source      string `json:"source"`
	IsComponent *bool  `json:"is_component"`
}

type UsersInfo struct {
	CurrentUser string    `json:"current_user"`
	Profiles    []Profile `json:"profiles"`
}

type Profile struct {
	Username           string `json:"username"`
	SID                string `json:"sid"`
	LastUseAt          string `json:"last_use_at"`
	LastProfileWriteAt string `json:"last_profile_write_at"`
	RecentLogonCount   int    `json:"recent_logon_count"`
}

// Validate checks required fields, collection/string bounds, and normalizes strings, MACs, and placeholder IDs.
func (p *Payload) Validate(now time.Time) error {
	if p.SchemaVersion != SupportedSchemaVersion {
		return validationErr("unsupported schema_version: %d", p.SchemaVersion)
	}
	p.Platform = strings.ToLower(trimMax(p.Platform, 32))
	if p.Platform == "" {
		p.Platform = "windows"
	}
	p.DeviceIdentity.Hostname = strings.TrimSpace(p.DeviceIdentity.Hostname)
	if p.DeviceIdentity.Hostname == "" {
		return validationErr("device_identity.hostname is required")
	}
	if len(p.DeviceIdentity.Hostname) > 128 {
		return validationErr("device_identity.hostname exceeds max length")
	}
	p.DeviceIdentity.Domain = strings.ToLower(trimMax(p.DeviceIdentity.Domain, 128))
	p.DeviceIdentity.FQDN = trimMax(p.DeviceIdentity.FQDN, 255)
	p.DeviceIdentity.SMBIOSUUID = cleanUUID(trimMax(p.DeviceIdentity.SMBIOSUUID, 64))
	p.DeviceIdentity.Serial = cleanSerial(trimMax(p.DeviceIdentity.Serial, 128))
	p.DeviceIdentity.HypervisorHost = strings.ToLower(trimMax(p.DeviceIdentity.HypervisorHost, 255))
	p.DeviceIdentity.HypervisorKind = strings.ToLower(trimMax(p.DeviceIdentity.HypervisorKind, 32))
	p.DeviceIdentity.VMName = trimMax(p.DeviceIdentity.VMName, 128)
	if len(p.HostedVMs) > 500 {
		return validationErr("hosted_vms exceeds limit (500)")
	}
	for i := range p.HostedVMs {
		p.HostedVMs[i].SMBIOSUUID = cleanUUID(trimMax(p.HostedVMs[i].SMBIOSUUID, 64))
		p.HostedVMs[i].VMName = trimMax(p.HostedVMs[i].VMName, 128)
		p.HostedVMs[i].GuestKind = strings.ToLower(trimMax(p.HostedVMs[i].GuestKind, 16))
		if p.HostedVMs[i].GuestKind == "" {
			p.HostedVMs[i].GuestKind = "qemu"
		}
	}
	p.DeviceIdentity.Manufacturer = trimMax(p.DeviceIdentity.Manufacturer, 128)
	p.DeviceIdentity.Model = trimMax(p.DeviceIdentity.Model, 128)
	p.DeviceIdentity.SKU = trimMax(p.DeviceIdentity.SKU, 128)

	if p.DeviceIdentity.ProductType < 0 || p.DeviceIdentity.ProductType > 3 {
		return validationErr("device_identity.product_type must be 0..3")
	}
	if p.DeviceIdentity.ProductType == 0 {
		p.DeviceIdentity.ProductType = 1
	}

	// Skew-bound client collected_at; server receipt time always drives liveness.
	p.CollectedAt = clampReportedTime(p.CollectedAt, now)

	// Bound all slice sizes to protect serialized SQLite writer.
	if len(p.Software) > 5000 {
		return validationErr("software list exceeds limit (5000)")
	}
	if len(p.Network) > 128 {
		return validationErr("network interface list exceeds limit (128)")
	}
	if len(p.Hardware.DIMMs) > 64 {
		return validationErr("dimms list exceeds limit (64)")
	}
	if len(p.Hardware.Disks) > 64 {
		return validationErr("disks list exceeds limit (64)")
	}
	if len(p.Hardware.Volumes) > 128 {
		return validationErr("volumes list exceeds limit (128)")
	}
	if len(p.Updates) > 500 {
		return validationErr("updates list exceeds limit (500)")
	}
	if len(p.Users.Profiles) > 500 {
		return validationErr("profiles list exceeds limit (500)")
	}
	if len(p.Printers) > 256 {
		return validationErr("printers list exceeds limit (256)")
	}
	if len(p.Displays) > 64 {
		return validationErr("displays list exceeds limit (64)")
	}
	if len(p.CollectorWarnings) > 100 {
		return validationErr("collector_warnings list exceeds limit (100)")
	}

	for i := range p.Network {
		p.Network[i].Name = trimMax(p.Network[i].Name, 256)
		p.Network[i].MAC = NormalizeMAC(p.Network[i].MAC)
		p.Network[i].AdapterType = normalizeAdapterType(p.Network[i].Name, p.Network[i].AdapterType, p.Network[i].IsVirtual)
		if p.Network[i].AdapterType == "virtual" {
			p.Network[i].IsVirtual = true
		}
		p.Network[i].Gateway = trimMax(p.Network[i].Gateway, 64)
		p.Network[i].DHCPServer = trimMax(p.Network[i].DHCPServer, 64)
		p.Network[i].DNSDomain = trimMax(p.Network[i].DNSDomain, 128)
		if len(p.Network[i].IPv4) > 32 {
			p.Network[i].IPv4 = p.Network[i].IPv4[:32]
		}
		if len(p.Network[i].IPv6) > 32 {
			p.Network[i].IPv6 = p.Network[i].IPv6[:32]
		}
		if len(p.Network[i].DNSServers) > 16 {
			p.Network[i].DNSServers = p.Network[i].DNSServers[:16]
		}
	}

	for i := range p.Software {
		p.Software[i].Name = trimMax(p.Software[i].Name, 256)
		p.Software[i].Version = trimMax(p.Software[i].Version, 128)
		p.Software[i].Publisher = trimMax(p.Software[i].Publisher, 256)
		p.Software[i].Arch = trimMax(p.Software[i].Arch, 32)
		scope := strings.ToLower(strings.TrimSpace(p.Software[i].Scope))
		if scope != "user" {
			scope = "machine"
		}
		p.Software[i].Scope = scope
		p.Software[i].InstallUser = trimMax(p.Software[i].InstallUser, 128)
		if scope == "user" && p.Software[i].InstallUser == "" {
			return validationErr("software[%d].install_user is required for user-scoped software", i)
		}
	}

	for i := range p.Users.Profiles {
		p.Users.Profiles[i].Username = trimMax(p.Users.Profiles[i].Username, 128)
		p.Users.Profiles[i].SID = trimMax(p.Users.Profiles[i].SID, 128)
	}
	if p.SoftwareScopeInfo != nil {
		if len(p.SoftwareScopeInfo.Users) > 500 {
			return validationErr("software_scope_info.users exceeds limit (500)")
		}
		for i := range p.SoftwareScopeInfo.Users {
			p.SoftwareScopeInfo.Users[i] = trimMax(p.SoftwareScopeInfo.Users[i], 128)
		}
	}

	return nil
}

// IsUserOnly reports whether this payload is a scoped user-login partial report.
func (p *Payload) IsUserOnly() bool {
	return p.SoftwareScopeInfo != nil && !p.SoftwareScopeInfo.Machine
}

// CanonicalInventoryHash hashes stable inventory state excluding heartbeat-only fields
// (collected_at, clock offset, free disk bytes, active user, warnings) and sorting unordered collections.
func CanonicalInventoryHash(p *Payload) (string, error) {
	swKeys := make([]string, 0, len(p.Software))
	for _, s := range p.Software {
		if s.Name == "" {
			continue
		}
		swKeys = append(swKeys, s.Name+"\x00"+s.Version+"\x00"+s.Publisher+"\x00"+s.Arch+"\x00"+s.Scope+"\x00"+s.InstallUser)
	}
	sort.Strings(swKeys)

	nicKeys := make([]string, 0, len(p.Network))
	for _, n := range p.Network {
		nicKeys = append(nicKeys, fmt.Sprintf("%s|%s|%s|%t|%s|%s",
			n.Name, n.MAC, n.AdapterType, n.IsVirtual, strings.Join(n.IPv4, ","), n.Gateway))
	}
	sort.Strings(nicKeys)

	updKeys := make([]string, 0, len(p.Updates))
	for _, u := range p.Updates {
		updKeys = append(updKeys, u.KBID+"|"+u.InstalledOn)
	}
	sort.Strings(updKeys)

	profKeys := make([]string, 0, len(p.Users.Profiles))
	for _, pr := range p.Users.Profiles {
		profKeys = append(profKeys, pr.Username+"|"+pr.SID)
	}
	sort.Strings(profKeys)

	dimmKeys := make([]string, 0, len(p.Hardware.DIMMs))
	for _, d := range p.Hardware.DIMMs {
		dimmKeys = append(dimmKeys, fmt.Sprintf("%s|%d|%s|%s", d.Slot, d.CapacityBytes, d.Manufacturer, d.PartNumber))
	}
	sort.Strings(dimmKeys)

	diskKeys := make([]string, 0, len(p.Hardware.Disks))
	for _, d := range p.Hardware.Disks {
		diskKeys = append(diskKeys, fmt.Sprintf("%d|%s|%s|%d|%s", d.Index, d.Model, d.Serial, d.SizeBytes, d.HealthStatus))
	}
	sort.Strings(diskKeys)

	volKeys := make([]string, 0, len(p.Hardware.Volumes))
	for _, v := range p.Hardware.Volumes {
		// Deliberately excludes free_bytes so normal disk churn does not trigger snapshots.
		volKeys = append(volKeys, fmt.Sprintf("%s|%s|%s|%d", v.MountPoint, v.Label, v.Filesystem, v.SizeBytes))
	}
	sort.Strings(volKeys)

	proj := struct {
		Identity DeviceIdentity `json:"id"`
		BIOS     string         `json:"bios"`
		CPU      string         `json:"cpu"`
		Cores    int            `json:"cores"`
		RAM      int64          `json:"ram"`
		OS       OSInfo         `json:"os"`
		DIMMs    []string       `json:"dimms"`
		Disks    []string       `json:"disks"`
		Volumes  []string       `json:"vols"`
		NICs     []string       `json:"nics"`
		Updates  []string       `json:"updates"`
		Software []string       `json:"sw"`
		Profiles []string       `json:"profiles"`
	}{
		Identity: p.DeviceIdentity,
		BIOS:     p.Hardware.BIOSVersion,
		CPU:      p.Hardware.CPUModel,
		Cores:    p.Hardware.CPUCores,
		RAM:      p.Hardware.RAMBytes,
		OS:       OSInfo{Name: p.OS.Name, Version: p.OS.Version, Build: p.OS.Build, Arch: p.OS.Arch, BootMode: p.OS.BootMode, SecureBoot: p.OS.SecureBoot, LicenseStatus: p.OS.LicenseStatus, LicenseChannel: p.OS.LicenseChannel},
		DIMMs:    dimmKeys,
		Disks:    diskKeys,
		Volumes:  volKeys,
		NICs:     nicKeys,
		Updates:  updKeys,
		Software: swKeys,
		Profiles: profKeys,
	}
	b, err := json.Marshal(proj)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:]), nil
}

func clampReportedTime(raw string, now time.Time) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return now.UTC().Format(time.RFC3339)
	}
	t, err := time.Parse(time.RFC3339, raw)
	if err != nil {
		return now.UTC().Format(time.RFC3339)
	}
	// Reject absurd future (>24h) or ancient (>10y) client clocks.
	if t.After(now.Add(24 * time.Hour)) {
		return now.UTC().Format(time.RFC3339)
	}
	if t.Before(now.AddDate(-10, 0, 0)) {
		return now.UTC().Format(time.RFC3339)
	}
	return t.UTC().Format(time.RFC3339)
}

func trimMax(s string, max int) string {
	s = strings.TrimSpace(s)
	if len(s) > max {
		return s[:max]
	}
	return s
}

// NormalizeMAC returns lowercase colon-separated aa:bb:cc:dd:ee:ff or empty string.
func NormalizeMAC(raw string) string {
	hexStr := strings.ToLower(nonHexRE.ReplaceAllString(strings.TrimSpace(raw), ""))
	if len(hexStr) != 12 {
		return ""
	}
	return fmt.Sprintf("%s:%s:%s:%s:%s:%s", hexStr[0:2], hexStr[2:4], hexStr[4:6], hexStr[6:8], hexStr[8:10], hexStr[10:12])
}

func cleanUUID(raw string) string {
	u := strings.ToLower(strings.TrimSpace(raw))
	switch u {
	case "", "00000000-0000-0000-0000-000000000000", "ffffffff-ffff-ffff-ffff-ffffffffffff", "03000200-0400-0500-0006-000700080009":
		return ""
	}
	return u
}

func cleanSerial(raw string) string {
	s := strings.TrimSpace(raw)
	switch strings.ToLower(s) {
	case "", "to be filled by o.e.m.", "default string", "defaultstring", "system serial number", "none", "0", "0123456789":
		return ""
	}
	return s
}

func normalizeAdapterType(name, raw string, isVirtual bool) string {
	t := strings.ToLower(strings.TrimSpace(raw))
	if t == "ethernet" || t == "wifi" || t == "bluetooth" || t == "virtual" || t == "other" {
		return t
	}
	if isVirtual {
		return "virtual"
	}
	ln := strings.ToLower(name)
	switch {
	case strings.Contains(ln, "miniport"), strings.Contains(ln, "virtual"), strings.Contains(ln, "kernel debug"), strings.Contains(ln, "loopback"):
		return "virtual"
	case strings.Contains(ln, "bluetooth"):
		return "bluetooth"
	case strings.Contains(ln, "wi-fi"), strings.Contains(ln, "wireless"), strings.Contains(ln, "802.11"), strings.Contains(ln, "wlan"):
		return "wifi"
	case strings.Contains(ln, "ethernet"), strings.Contains(ln, "gigabit"), strings.Contains(ln, "i217"), strings.Contains(ln, "realtek pcie"):
		return "ethernet"
	default:
		return "other"
	}
}

func DetectRole(id DeviceIdentity) string {
	if id.ProductType == 2 || id.ProductType == 3 {
		return "server"
	}
	return "desktop"
}

// IsLikelyComponent identifies runtime/component packages so the UI can hide noise by default.
func IsLikelyComponent(sw Software) bool {
	if sw.IsComponent != nil {
		return *sw.IsComponent
	}
	n := strings.ToLower(sw.Name)
	return strings.Contains(n, "visual c++") ||
		strings.Contains(n, "vc++") ||
		strings.Contains(n, "webview2") ||
		strings.Contains(n, "click-to-run extensibility") ||
		strings.Contains(n, "update health tools") ||
		strings.Contains(n, "meeting add-in") ||
		strings.Contains(n, ".net runtime") ||
		strings.Contains(n, ".net host")
}

func firstUsableIPv4(ips []string) string {
	for _, raw := range ips {
		ip := stripCIDR(raw)
		a, err := netip.ParseAddr(ip)
		if err != nil || !a.Is4() || a.IsLoopback() || a.IsLinkLocalUnicast() {
			continue
		}
		return a.String()
	}
	return ""
}

func isPreferredHostBridge(name string) bool {
	n := strings.ToLower(strings.TrimSpace(name))
	return strings.HasPrefix(n, "vmbr") || strings.HasPrefix(n, "vethernet") ||
		strings.Contains(n, "hyper-v virtual ethernet") || strings.HasPrefix(n, "bond")
}

func isContainerOrTunnelNIC(name string) bool {
	n := strings.ToLower(strings.TrimSpace(name))
	if isPreferredHostBridge(n) {
		return false
	}
	return n == "lo" || strings.HasPrefix(n, "docker") || strings.HasPrefix(n, "br-") ||
		strings.HasPrefix(n, "veth") || strings.HasPrefix(n, "virbr") ||
		strings.HasPrefix(n, "cni") || strings.HasPrefix(n, "flannel") ||
		strings.HasPrefix(n, "kube") || strings.HasPrefix(n, "wt") ||
		strings.HasPrefix(n, "wg") || strings.HasPrefix(n, "tun") ||
		strings.HasPrefix(n, "tap") || strings.HasPrefix(n, "tailscale")
}

// PrimaryIPAndMAC picks a single physical adapter first so IP and MAC always come from the same NIC.
// When no physical NIC holds an IPv4 (common on Proxmox vmbr0 and Hyper-V vEthernet hosts), it falls
// back to the host bridge/vSwitch for primary_ip while still preferring a physical NIC for MAC correlation.
func PrimaryIPAndMAC(nics []NIC) (ip, mac string) {
	// 1. Prefer an active physical NIC with IPv4.
	for _, n := range nics {
		if n.IsVirtual || n.AdapterType == "virtual" || n.AdapterType == "bluetooth" {
			continue
		}
		if n.LinkUp {
			if addr := firstUsableIPv4(n.IPv4); addr != "" {
				return addr, n.MAC
			}
		}
	}
	// 2. Next prefer any physical NIC with IPv4.
	for _, n := range nics {
		if n.IsVirtual || n.AdapterType == "virtual" || n.AdapterType == "bluetooth" {
			continue
		}
		if addr := firstUsableIPv4(n.IPv4); addr != "" {
			return addr, n.MAC
		}
	}

	// Best physical MAC for switch-port correlation (active first).
	physMAC := ""
	for _, n := range nics {
		if n.IsVirtual || n.AdapterType == "virtual" || n.AdapterType == "bluetooth" {
			continue
		}
		if n.LinkUp && n.MAC != "" {
			physMAC = n.MAC
			break
		}
		if physMAC == "" && n.MAC != "" {
			physMAC = n.MAC
		}
	}

	// 3. Fallback for VM hosts (Proxmox vmbr0, Hyper-V vEthernet): prefer host bridges with gateway, then link up.
	bestIP, bestMAC, bestScore := "", "", -1
	for _, n := range nics {
		if isContainerOrTunnelNIC(n.Name) {
			continue
		}
		addr := firstUsableIPv4(n.IPv4)
		if addr == "" {
			continue
		}
		score := 0
		if isPreferredHostBridge(n.Name) {
			score += 20
		}
		if n.Gateway != "" {
			score += 10
		}
		if n.LinkUp {
			score += 5
		}
		if score > bestScore {
			bestScore = score
			bestIP = addr
			bestMAC = n.MAC
		}
	}
	if bestIP != "" {
		if physMAC != "" {
			return bestIP, physMAC
		}
		return bestIP, bestMAC
	}

	// 4. Otherwise any physical NIC with a MAC.
	if physMAC != "" {
		return "", physMAC
	}
	return "", ""
}

func stripCIDR(s string) string {
	s = strings.TrimSpace(s)
	if p, err := netip.ParsePrefix(s); err == nil {
		return p.Addr().String()
	}
	if a, err := netip.ParseAddr(s); err == nil {
		return a.String()
	}
	return s
}

var _ = errors.Is
