package web

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/wesleydeal/netgather/internal/auth"
	"github.com/wesleydeal/netgather/internal/ingest"
	"github.com/wesleydeal/netgather/internal/intune"
	"github.com/wesleydeal/netgather/internal/network"
)

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeJSONErr(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}

func decodeJSON(w http.ResponseWriter, r *http.Request, dst any) bool {
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	if err := json.NewDecoder(r.Body).Decode(dst); err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			writeJSONErr(w, http.StatusRequestEntityTooLarge, "Request body too large")
			return false
		}
		writeJSONErr(w, http.StatusBadRequest, "Invalid JSON")
		return false
	}
	return true
}

func nonNil[T any](s []T) []T {
	if s == nil {
		return []T{}
	}
	return s
}

func boolPtr(n sql.NullInt64) *bool {
	if !n.Valid {
		return nil
	}
	v := n.Int64 == 1
	return &v
}

func floatPtr(n sql.NullFloat64) *float64 {
	if !n.Valid {
		return nil
	}
	v := n.Float64
	return &v
}

func nullIfEmpty(s string) any {
	if s == "" {
		return nil
	}
	return s
}

func shortUserOrEmpty(u string) string {
	if strings.TrimSpace(u) == "" {
		return ""
	}
	return shortUser(u)
}

func (s *Server) registerUIAPI(admin *http.ServeMux) {
	admin.HandleFunc("GET /api/ui/bootstrap", s.handleUIBootstrap)
	admin.HandleFunc("GET /api/ui/devices/{id}", s.handleUIDeviceDetail)
	admin.HandleFunc("PATCH /api/ui/devices/{id}", s.handleUIDeviceUpdate)
	admin.HandleFunc("GET /api/ui/software", s.handleUISoftware)
	admin.HandleFunc("GET /api/ui/users", s.handleUIUsers)
	admin.HandleFunc("GET /api/ui/network", s.handleUINetwork)
	admin.HandleFunc("GET /api/ui/network/topology", s.handleUINetworkTopology)
	admin.HandleFunc("GET /api/ui/network/endpoints", s.handleUINetworkEndpoints)
	admin.HandleFunc("GET /api/ui/network/{id}", s.handleUINetworkDetail)
	admin.HandleFunc("POST /api/ui/network/poll", s.handleUINetworkPollAll)
	admin.HandleFunc("POST /api/ui/network/{id}/poll", s.handleUINetworkPollOne)
	admin.HandleFunc("GET /api/ui/quarantine", s.handleUIQuarantine)
	admin.HandleFunc("POST /api/ui/quarantine/{id}/accept-new", s.handleUIQuarantineAcceptNew)
	admin.HandleFunc("POST /api/ui/quarantine/{id}/assign", s.handleUIQuarantineAssign)
	admin.HandleFunc("POST /api/ui/quarantine/{id}/dismiss", s.handleUIQuarantineDismiss)
	admin.HandleFunc("GET /api/ui/settings", s.handleUISettings)
	admin.HandleFunc("POST /api/ui/settings/subnets", s.handleUIAddSubnet)
	admin.HandleFunc("DELETE /api/ui/settings/subnets/{id}", s.handleUIDeleteSubnet)
	admin.HandleFunc("POST /api/ui/settings/network", s.handleUIAddNetworkDevice)
	admin.HandleFunc("POST /api/ui/settings/network/{id}/toggle", s.handleUIToggleNetworkDevice)
	admin.HandleFunc("DELETE /api/ui/settings/network/{id}", s.handleUIDeleteNetworkDevice)
	admin.HandleFunc("POST /api/ui/settings/intune/sync", s.handleUIIntuneSync)
	admin.HandleFunc("POST /api/ui/settings/tokens", s.handleUICreateToken)
	admin.HandleFunc("POST /api/ui/settings/tokens/{id}/revoke", s.handleUIRevokeToken)
	admin.HandleFunc("POST /api/ui/settings/admins", s.handleUIAddAdmin)
	admin.HandleFunc("DELETE /api/ui/settings/admins/{id}", s.handleUIDeleteAdmin)
	admin.HandleFunc("POST /api/ui/settings/eol-rules", s.handleUIAddEOLRule)
	admin.HandleFunc("POST /api/ui/settings/eol-rules/{id}/toggle", s.handleUIToggleEOLRule)
	admin.HandleFunc("DELETE /api/ui/settings/eol-rules/{id}", s.handleUIDeleteEOLRule)
	admin.HandleFunc("POST /api/ui/settings/ignored-users", s.handleUIAddIgnoredUser)
	admin.HandleFunc("DELETE /api/ui/settings/ignored-users/{id}", s.handleUIDeleteIgnoredUser)
	admin.HandleFunc("POST /api/ui/settings/user-aliases", s.handleUIAddUserAlias)
	admin.HandleFunc("DELETE /api/ui/settings/user-aliases/{id}", s.handleUIDeleteUserAlias)
}

type uiNetDevice struct {
	network.Device
	DisplayName string `json:"displayName"`
}

func toUINetDevices(in []network.Device) []uiNetDevice {
	out := make([]uiNetDevice, 0, len(in))
	for _, d := range in {
		out = append(out, uiNetDevice{Device: d, DisplayName: d.DisplayName()})
	}
	return out
}

type uiDeviceSummary struct {
	ID                    string                 `json:"id"`
	Platform              string                 `json:"platform"`
	Hostname              string                 `json:"hostname"`
	FQDN                  string                 `json:"fqdn"`
	Domain                string                 `json:"domain"`
	Role                  string                 `json:"role"`
	RoleDetected          string                 `json:"roleDetected"`
	RoleOverride          string                 `json:"roleOverride"`
	Status                string                 `json:"status"`
	PrimaryUser           string                 `json:"primaryUser"`
	PrimaryUserShort      string                 `json:"primaryUserShort"`
	CurrentUser           string                 `json:"currentUser"`
	CurrentUserShort      string                 `json:"currentUserShort"`
	Building              string                 `json:"building"`
	Room                  string                 `json:"room"`
	OSName                string                 `json:"osName"`
	OSVersion             string                 `json:"osVersion"`
	OSBuild               string                 `json:"osBuild"`
	OSLabel               string                 `json:"osLabel"`
	IsEOL                 bool                   `json:"isEol"`
	RAMBytes              int64                  `json:"ramBytes"`
	DiskTotal             int64                  `json:"diskTotal"`
	DiskFree              int64                  `json:"diskFree"`
	DiskFreePct           int                    `json:"diskFreePct"`
	PrimaryIP             string                 `json:"primaryIp"`
	PrimaryMAC            string                 `json:"primaryMac"`
	Model                 string                 `json:"model"`
	Serial                string                 `json:"serial"`
	SecureBoot            *bool                  `json:"secureBoot"`
	LatestKB              string                 `json:"latestKb"`
	LatestKBDate          string                 `json:"latestKbDate"`
	StaleKB               bool                   `json:"staleKb"`
	LowDisk               bool                   `json:"lowDisk"`
	ClockDrift            bool                   `json:"clockDrift"`
	TimeOffsetMS          *float64               `json:"timeOffsetMs"`
	TimeSyncOK            *bool                  `json:"timeSyncOk"`
	Retired               bool                   `json:"retired"`
	RetiredReporting      bool                   `json:"retiredReporting"`
	LastSeenAt            string                 `json:"lastSeenAt"`
	IsVirtual             bool                   `json:"isVirtual"`
	HypervisorHost        string                 `json:"hypervisorHost"`
	HypervisorKind        string                 `json:"hypervisorKind"`
	HypervisorHostID      string                 `json:"hypervisorHostId"`
	HypervisorName        string                 `json:"hypervisorName"`
	IntuneEnrolled        bool                   `json:"intuneEnrolled"`
	IntuneComplianceState string                 `json:"intuneComplianceState"`
	IntuneEncrypted       *bool                  `json:"intuneEncrypted"`
	Ownership             string                 `json:"ownership"`
	DeviceCategory        string                 `json:"deviceCategory"`
	Manufacturer          string                 `json:"manufacturer"`
	BootMode              string                 `json:"bootMode"`
	Flags                 []string               `json:"flags"`
	NetLoc                *network.LocationMatch `json:"netLoc,omitempty"`
}

func toUIDeviceSummary(d DeviceSummary) uiDeviceSummary {
	staleKB := !d.Retired && isStaleKBFor(d.Platform, d.LatestKBDate)
	lowDisk := !d.Retired && isLowDisk(d.DiskTotal, d.DiskFree)
	clockDrift := !d.Retired && isClockDrift(d.TimeSyncOK, d.TimeOffsetMS)
	var flags []string
	if d.RetiredReporting {
		flags = append(flags, "retired_reporting")
	}
	if !d.Retired {
		if d.IsEOL {
			flags = append(flags, "eol")
		}
		if d.SecureBoot.Valid && d.SecureBoot.Int64 == 0 {
			flags = append(flags, "sb")
		}
		if staleKB {
			flags = append(flags, "kb")
		}
		if lowDisk {
			flags = append(flags, "disk")
		}
		if clockDrift {
			flags = append(flags, "clock")
		}
	}
	return uiDeviceSummary{
		ID: d.ID, Platform: d.Platform, Hostname: d.Hostname, FQDN: d.FQDN, Domain: d.Domain,
		Role: d.Role, RoleDetected: d.RoleDetected, RoleOverride: d.RoleOverride, Status: d.Status,
		PrimaryUser: d.PrimaryUser, PrimaryUserShort: shortUserOrEmpty(d.PrimaryUser),
		CurrentUser: d.CurrentUser, CurrentUserShort: shortUserOrEmpty(d.CurrentUser),
		Building: d.Building, Room: d.Room,
		OSName: d.OSName, OSVersion: d.OSVersion, OSBuild: d.OSBuild, OSLabel: osLabel(d),
		IsEOL: !d.Retired && d.IsEOL, RAMBytes: d.RAMBytes,
		DiskTotal: d.DiskTotal, DiskFree: d.DiskFree, DiskFreePct: diskPct(d.DiskTotal, d.DiskFree),
		PrimaryIP: stripCIDR(d.PrimaryIP), PrimaryMAC: d.PrimaryMAC, Model: d.Model, Serial: d.Serial,
		SecureBoot: boolPtr(d.SecureBoot), LatestKB: d.LatestKB, LatestKBDate: d.LatestKBDate,
		StaleKB: staleKB, LowDisk: lowDisk, ClockDrift: clockDrift,
		TimeOffsetMS: floatPtr(d.TimeOffsetMS), TimeSyncOK: boolPtr(d.TimeSyncOK),
		Retired: d.Retired, RetiredReporting: d.RetiredReporting, LastSeenAt: d.LastSeenAt,
		IsVirtual: d.IsVirtual, HypervisorHost: d.HypervisorHost, HypervisorKind: d.HypervisorKind,
		HypervisorHostID: d.HypervisorHostID, HypervisorName: d.HypervisorName,
		IntuneEnrolled: d.IntuneLastSyncAt != "", IntuneComplianceState: d.IntuneComplianceState,
		IntuneEncrypted: boolPtr(d.IntuneEncrypted), Ownership: d.Ownership, DeviceCategory: d.DeviceCategory,
		Manufacturer: d.Manufacturer, BootMode: d.BootMode, Flags: flags, NetLoc: d.NetLoc,
	}
}

type uiCountEntry struct {
	Key   string `json:"key"`
	Label string `json:"label"`
	Count int    `json:"count"`
}

func sortedCounts(m map[string]int, labelFn func(string) string) []uiCountEntry {
	out := make([]uiCountEntry, 0, len(m))
	for k, v := range m {
		lbl := k
		if labelFn != nil {
			lbl = labelFn(k)
		}
		out = append(out, uiCountEntry{Key: k, Label: lbl, Count: v})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Count == out[j].Count {
			return out[i].Label < out[j].Label
		}
		return out[i].Count > out[j].Count
	})
	return out
}

func (s *Server) handleUIBootstrap(w http.ResponseWriter, r *http.Request) {
	subnets, err := s.loadSubnets(r)
	if err != nil {
		writeJSONErr(w, http.StatusInternalServerError, "Database error")
		return
	}
	rawDevices, counts, err := s.loadAllDevices(r, subnets)
	if err != nil {
		writeJSONErr(w, http.StatusInternalServerError, "Database error")
		return
	}
	devices := make([]uiDeviceSummary, 0, len(rawDevices))
	var newestISO string
	for _, d := range rawDevices {
		devices = append(devices, toUIDeviceSummary(d))
		if d.LastSeenAt > newestISO {
			newestISO = d.LastSeenAt
		}
	}

	netDevs, _ := s.netStore.ListDevices(r.Context())
	netItems := make([]map[string]any, 0, len(netDevs))
	netErrors := 0
	for _, nd := range netDevs {
		if nd.Enabled && nd.LastError != "" {
			netErrors++
		}
		netItems = append(netItems, map[string]any{
			"id": nd.ID, "name": nd.DisplayName(), "host": nd.Host, "kind": nd.Kind,
			"building": nd.Building, "model": nd.Model, "lastError": nd.LastError,
			"portCount": nd.PortCount, "upPortCount": nd.UpPortCount,
			"apCount": nd.APCount, "clientCount": nd.ClientCount,
		})
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"userEmail": auth.UserEmail(r.Context()),
		"csrfToken": auth.CSRFToken(r.Context()),
		"devMode":   s.cfg.DevMode,
		"syncedAt":  time.Now().UTC().Format(time.RFC3339),
		"counts": map[string]any{
			"attention": counts.Attention, "total": counts.Total,
			"active": counts.Active, "stale": counts.Stale, "missing": counts.Missing,
			"retired": counts.Retired, "retiredReporting": counts.RetiredReporting,
			"quarantine": counts.Quarantine,
			"desktops":   counts.Desktops, "servers": counts.Servers,
			"appliances": counts.Appliances, "labs": counts.Labs,
			"eol": counts.EOL, "noSb": counts.NoSB, "staleKb": counts.StaleKB,
			"lowDisk": counts.LowDisk, "clockDrift": counts.ClockDrift,
			"netErrors": netErrors, "netTotal": len(netDevs),
			"buildings":  sortedCounts(counts.Buildings, nil),
			"platforms":  sortedCounts(counts.Platforms, platformLabel),
			"lastIngest": newestISO,
		},
		"devices":        devices,
		"networkDevices": netItems,
	})
}

type uiUpdateItem struct {
	KB       string `json:"kb"`
	Linkable bool   `json:"linkable"`
}

type uiUpdateDay struct {
	Date  string         `json:"date"`
	Items []uiUpdateItem `json:"items"`
}

type uiDeviceSoftware struct {
	ID          int64  `json:"id"`
	Name        string `json:"name"`
	Version     string `json:"version"`
	Publisher   string `json:"publisher"`
	Arch        string `json:"arch"`
	Scope       string `json:"scope"`
	InstallUser string `json:"installUser"`
	IsRuntime   bool   `json:"isRuntime"`
}

type uiNIC struct {
	Name      string `json:"name"`
	MAC       string `json:"mac"`
	Type      string `json:"type"`
	IPv4      string `json:"ipv4"`
	Gateway   string `json:"gateway"`
	DHCP      string `json:"dhcp"`
	SpeedMbps int    `json:"speedMbps"`
	IsVirtual bool   `json:"isVirtual"`
	LinkUp    bool   `json:"linkUp"`
}

type uiProfile struct {
	Username      string `json:"username"`
	CanonicalUser string `json:"canonicalUser"`
	LastUse       string `json:"lastUse"`
	Logons        int    `json:"logons"`
	Ignored       bool   `json:"ignored"`
	IsPrimary     bool   `json:"isPrimary"`
}

type uiChange struct {
	Date     string `json:"date"`
	Category string `json:"category"`
	Summary  string `json:"summary"`
}

type uiVMLink struct {
	ID       string `json:"id"`
	Hostname string `json:"hostname"`
	VMName   string `json:"vmName"`
	Status   string `json:"status"`
}

func (s *Server) handleUIDeviceDetail(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	id := r.PathValue("id")
	subnets, err := s.loadSubnets(r)
	if err != nil {
		writeJSONErr(w, http.StatusInternalServerError, "Database error")
		return
	}

	var (
		hostname, fqdn, domain, smbiosUUID, serial, platform, manufacturer, model, bios string
		cpuModel, osName, osVersion, osBuild, bootMode                                  string
		roleDetected, roleOverride, room, owner, notes                                  string
		primComputed, primOverride, currentUser, primaryIP, primaryMAC, timeSource      string
		firstSeenAt, lastSeenAt, hvHost, hvKind, vmName                                 string
		intuneComp, intuneLastSync, deviceCategory                                      string
		cpuCores, cpuThreads, virtInt, retiredInt                                       int
		ramBytes, diskTotal, diskFree                                                   int64
		secureBoot, timeSyncOK, intuneEnc                                               sql.NullInt64
		timeOffsetMS                                                                    sql.NullFloat64
	)
	err = s.db.QueryRowContext(ctx, `
		SELECT hostname, COALESCE(fqdn,''), COALESCE(domain,''), COALESCE(smbios_uuid,''), COALESCE(serial,''),
		       platform, is_virtual, COALESCE(hypervisor_host,''), COALESCE(hypervisor_kind,''), COALESCE(vm_name,''),
		       COALESCE(manufacturer,''), COALESCE(model,''), COALESCE(bios_version,''),
		       COALESCE(cpu_model,''), cpu_cores, cpu_threads, ram_bytes,
		       COALESCE(os_name,''), COALESCE(os_version,''), COALESCE(os_build,''), COALESCE(boot_mode,''), secure_boot,
		       role_detected, COALESCE(role_override,''), room, owner, notes,
		       COALESCE(primary_user_computed,''), COALESCE(primary_user_override,''), COALESCE(current_user,''),
		       COALESCE(primary_ip,''), COALESCE(primary_mac,''), disk_total_bytes, disk_free_bytes,
		       COALESCE(time_source,''), time_offset_ms, time_sync_ok, retired, first_seen_at, last_seen_at,
		       COALESCE(intune_compliance_state,''), intune_encrypted, COALESCE(intune_last_sync_at,''), COALESCE(device_category,'')
		FROM devices WHERE id = ?`, id).Scan(
		&hostname, &fqdn, &domain, &smbiosUUID, &serial,
		&platform, &virtInt, &hvHost, &hvKind, &vmName,
		&manufacturer, &model, &bios,
		&cpuModel, &cpuCores, &cpuThreads, &ramBytes,
		&osName, &osVersion, &osBuild, &bootMode, &secureBoot,
		&roleDetected, &roleOverride, &room, &owner, &notes,
		&primComputed, &primOverride, &currentUser,
		&primaryIP, &primaryMAC, &diskTotal, &diskFree,
		&timeSource, &timeOffsetMS, &timeSyncOK, &retiredInt, &firstSeenAt, &lastSeenAt,
		&intuneComp, &intuneEnc, &intuneLastSync, &deviceCategory,
	)
	if errors.Is(err, sql.ErrNoRows) {
		writeJSONErr(w, http.StatusNotFound, "Device not found")
		return
	}
	if err != nil {
		writeJSONErr(w, http.StatusInternalServerError, "Database error")
		return
	}

	retired := retiredInt == 1
	role := roleDetected
	if roleOverride != "" {
		role = roleOverride
	}
	primaryUser := primComputed
	if primOverride != "" {
		primaryUser = primOverride
	}
	now := time.Now().UTC()
	status := computeStatus(lastSeenAt, retired, now)
	isEOL := false
	if rules, rErr := s.loadEOLRules(r); rErr == nil {
		isEOL = matchesEOLRules(platform, osName, osBuild, rules)
	}
	retiredReporting := false
	if retired {
		if t, tErr := time.Parse(time.RFC3339, lastSeenAt); tErr == nil && now.Sub(t) <= 7*24*time.Hour {
			retiredReporting = true
		}
	}

	updates, updateCount := s.loadDeviceUpdates(ctx, id)
	software := s.loadDeviceSoftware(ctx, id)
	nics := s.loadDeviceNICs(ctx, id)
	profiles := s.loadDeviceProfiles(ctx, id, primaryUser)
	changes := s.loadDeviceChanges(ctx, id)
	hostID, hostName, hostedVMs := s.loadDeviceVMLinks(ctx, id, fqdn, hostname, hvHost, now)
	netLoc, resolvedIP, ipFromNetwork := s.resolveDeviceNetLoc(ctx, primaryMAC, primaryIP, nics)
	building := matchBuilding(resolvedIP, subnets)

	writeJSON(w, http.StatusOK, map[string]any{
		"device": map[string]any{
			"id": id, "hostname": hostname, "fqdn": fqdn, "domain": domain,
			"smbiosUuid": smbiosUUID, "serial": serial, "platform": platform,
			"isVirtual": virtInt == 1, "hypervisorHost": hvHost, "hypervisorKind": hvKind,
			"hypervisorHostId": hostID, "hypervisorName": hostName, "vmName": vmName,
			"manufacturer": manufacturer, "model": model, "bios": bios,
			"cpuModel": cpuModel, "cpuCores": cpuCores, "cpuThreads": cpuThreads, "ramBytes": ramBytes,
			"osName": osName, "osVersion": osVersion, "osBuild": osBuild,
			"osLabel":  osLabel(DeviceSummary{OSName: osName, OSVersion: osVersion}),
			"bootMode": bootMode, "secureBoot": boolPtr(secureBoot),
			"role": role, "roleDetected": roleDetected, "roleOverride": roleOverride,
			"room": room, "owner": owner, "notes": notes, "building": building,
			"status": status, "isEol": !retired && isEOL, "retired": retired, "retiredReporting": retiredReporting,
			"primaryUser": primaryUser, "primaryUserComputed": primComputed, "primaryUserOverride": primOverride,
			"currentUser": currentUser, "primaryIp": stripCIDR(resolvedIP), "ipFromNetwork": ipFromNetwork,
			"primaryMac": primaryMAC, "diskTotal": diskTotal, "diskFree": diskFree,
			"diskFreePct": diskPct(diskTotal, diskFree), "lowDisk": !retired && isLowDisk(diskTotal, diskFree),
			"timeSource": timeSource, "timeOffsetMs": floatPtr(timeOffsetMS),
			"clockDrift":  !retired && isClockDrift(timeSyncOK, timeOffsetMS),
			"firstSeenAt": firstSeenAt, "lastSeenAt": lastSeenAt,
			"intuneComplianceState": intuneComp, "intuneEncrypted": boolPtr(intuneEnc),
			"intuneLastSyncAt": intuneLastSync, "deviceCategory": deviceCategory,
		},
		"netLoc":      netLoc,
		"hostedVms":   hostedVMs,
		"updates":     updates,
		"updateCount": updateCount,
		"software":    software,
		"nics":        nics,
		"profiles":    profiles,
		"changes":     changes,
	})
}

func (s *Server) loadDeviceUpdates(ctx context.Context, id string) ([]uiUpdateDay, int) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT kb_id, COALESCE(installed_on,'') AS day
		FROM device_updates WHERE device_id = ?
		ORDER BY day DESC, kb_id COLLATE NOCASE`, id)
	if err != nil {
		return nil, 0
	}
	defer func() { _ = rows.Close() }()
	var updates []uiUpdateDay
	count := 0
	for rows.Next() {
		var kb, date string
		if rows.Scan(&kb, &date) == nil {
			if len(updates) == 0 || updates[len(updates)-1].Date != date {
				updates = append(updates, uiUpdateDay{Date: date})
			}
			day := &updates[len(updates)-1]
			day.Items = append(day.Items, uiUpdateItem{KB: kb, Linkable: kbIDPattern.MatchString(kb)})
			count++
		}
	}
	return updates, count
}

func (s *Server) loadDeviceSoftware(ctx context.Context, id string) []uiDeviceSoftware {
	rows, err := s.db.QueryContext(ctx, `
		SELECT c.id, c.name, c.version, c.publisher, c.arch, c.is_component, ds.scope, ds.install_user
		FROM device_software ds
		JOIN software_catalog c ON c.id = ds.software_id
		WHERE ds.device_id = ?
		ORDER BY c.name, c.version`, id)
	if err != nil {
		return []uiDeviceSoftware{}
	}
	defer func() { _ = rows.Close() }()
	out := []uiDeviceSoftware{}
	for rows.Next() {
		var sw uiDeviceSoftware
		var comp int
		if rows.Scan(&sw.ID, &sw.Name, &sw.Version, &sw.Publisher, &sw.Arch, &comp, &sw.Scope, &sw.InstallUser) == nil {
			sw.IsRuntime = comp == 1
			out = append(out, sw)
		}
	}
	return out
}

func (s *Server) loadDeviceNICs(ctx context.Context, id string) []uiNIC {
	rows, err := s.db.QueryContext(ctx, `
		SELECT name, COALESCE(mac_normalized,''), adapter_type, is_virtual, link_up, COALESCE(link_speed_mbps,0), COALESCE(primary_ipv4,''), COALESCE(gateway,''), COALESCE(dhcp_server,'')
		FROM device_nics WHERE device_id = ? ORDER BY is_virtual, link_up DESC, name`, id)
	if err != nil {
		return []uiNIC{}
	}
	defer func() { _ = rows.Close() }()
	out := []uiNIC{}
	for rows.Next() {
		var n uiNIC
		var v, up int
		if rows.Scan(&n.Name, &n.MAC, &n.Type, &v, &up, &n.SpeedMbps, &n.IPv4, &n.Gateway, &n.DHCP) == nil {
			n.IsVirtual = v == 1
			n.LinkUp = up == 1
			out = append(out, n)
		}
	}
	return out
}

func (s *Server) loadDeviceProfiles(ctx context.Context, id, primaryUser string) []uiProfile {
	rows, err := s.db.QueryContext(ctx, `
		SELECT username, COALESCE(NULLIF(canonical_user,''), lower(username)), COALESCE(last_use_at,''), recent_logon_count, is_ignored
		FROM device_profiles WHERE device_id = ? ORDER BY is_ignored, last_use_at DESC`, id)
	if err != nil {
		return []uiProfile{}
	}
	defer func() { _ = rows.Close() }()
	out := []uiProfile{}
	for rows.Next() {
		var p uiProfile
		var ig int
		if rows.Scan(&p.Username, &p.CanonicalUser, &p.LastUse, &p.Logons, &ig) == nil {
			p.Ignored = ig == 1
			p.IsPrimary = p.Username == primaryUser
			out = append(out, p)
		}
	}
	return out
}

func (s *Server) loadDeviceChanges(ctx context.Context, id string) []uiChange {
	rows, err := s.db.QueryContext(ctx, `
		SELECT detected_at, category, summary
		FROM device_changes WHERE device_id = ? ORDER BY detected_at DESC, id DESC LIMIT 100`, id)
	if err != nil {
		return []uiChange{}
	}
	defer func() { _ = rows.Close() }()
	out := []uiChange{}
	for rows.Next() {
		var c uiChange
		if rows.Scan(&c.Date, &c.Category, &c.Summary) == nil {
			out = append(out, c)
		}
	}
	return out
}

func (s *Server) loadDeviceVMLinks(ctx context.Context, id, fqdn, hostname, hvHost string, now time.Time) (hostID, hostName string, vms []uiVMLink) {
	if hvHost != "" {
		shortHost := strings.SplitN(hvHost, ".", 2)[0]
		_ = s.db.QueryRowContext(ctx, `
			SELECT id, hostname FROM devices
			WHERE lower(COALESCE(fqdn,'')) = lower(?) OR lower(hostname) = lower(?)
			LIMIT 1`, hvHost, shortHost).Scan(&hostID, &hostName)
	}
	vms = []uiVMLink{}
	hvFQDN := strings.ToLower(strings.TrimSpace(fqdn))
	hvShort := strings.ToLower(strings.TrimSpace(hostname))
	if hvShort == "" {
		return hostID, hostName, vms
	}
	rows, err := s.db.QueryContext(ctx, `
		SELECT id, hostname, COALESCE(vm_name,''), last_seen_at, retired
		FROM devices
		WHERE id <> ? AND hypervisor_host IS NOT NULL AND hypervisor_host <> ''
		  AND (lower(hypervisor_host) = ? OR lower(hypervisor_host) = ? OR lower(substr(hypervisor_host, 1, instr(hypervisor_host || '.', '.') - 1)) = ?)
		ORDER BY hostname ASC`, id, hvFQDN, hvShort, hvShort)
	if err != nil {
		return hostID, hostName, vms
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var vm uiVMLink
		var lastSeen string
		var ret int
		if rows.Scan(&vm.ID, &vm.Hostname, &vm.VMName, &lastSeen, &ret) == nil {
			vm.Status = computeStatus(lastSeen, ret == 1, now)
			vms = append(vms, vm)
		}
	}
	return hostID, hostName, vms
}

func (s *Server) resolveDeviceNetLoc(ctx context.Context, primaryMAC, primaryIP string, nics []uiNIC) (*network.LocationMatch, string, bool) {
	candMACs := make([]string, 0, len(nics)+1)
	if primaryMAC != "" {
		candMACs = append(candMACs, primaryMAC)
	}
	for _, n := range nics {
		if !n.IsVirtual && n.MAC != "" {
			candMACs = append(candMACs, n.MAC)
		}
	}
	if len(candMACs) == 0 {
		return nil, primaryIP, false
	}
	var netLoc *network.LocationMatch
	if locs, err := s.netStore.ResolveMACLocations(ctx, candMACs); err == nil {
		for _, m := range candMACs {
			if l, ok := locs[m]; ok {
				lc := l
				netLoc = &lc
				break
			}
		}
	}
	if primaryIP != "" {
		return netLoc, primaryIP, false
	}
	if netLoc != nil && netLoc.IP != "" {
		return netLoc, netLoc.IP, true
	}
	if arpIPs, err := s.netStore.LookupARPIPs(ctx, candMACs); err == nil {
		for _, m := range candMACs {
			if ip := arpIPs[m]; ip != "" {
				return netLoc, ip, true
			}
		}
	}
	return netLoc, "", false
}

func (s *Server) handleUIDeviceUpdate(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	var req struct {
		RoleOverride        string `json:"roleOverride"`
		Room                string `json:"room"`
		Owner               string `json:"owner"`
		PrimaryUserOverride string `json:"primaryUserOverride"`
		Notes               string `json:"notes"`
		Retired             bool   `json:"retired"`
	}
	if !decodeJSON(w, r, &req) {
		return
	}
	roleOv := strings.TrimSpace(req.RoleOverride)
	switch roleOv {
	case "", "desktop", "server", "appliance", "lab":
	default:
		writeJSONErr(w, http.StatusBadRequest, "Invalid role")
		return
	}
	retired := 0
	if req.Retired {
		retired = 1
	}
	res, err := s.db.ExecContext(r.Context(), `
		UPDATE devices SET role_override = ?, room = ?, owner = ?, primary_user_override = ?, notes = ?, retired = ?
		WHERE id = ?`,
		nullIfEmpty(roleOv), strings.TrimSpace(req.Room), strings.TrimSpace(req.Owner),
		nullIfEmpty(strings.TrimSpace(req.PrimaryUserOverride)), strings.ReplaceAll(req.Notes, "\r\n", "\n"),
		retired, id)
	if err != nil {
		writeJSONErr(w, http.StatusInternalServerError, "Database error")
		return
	}
	if n, _ := res.RowsAffected(); n == 0 {
		writeJSONErr(w, http.StatusNotFound, "Device not found")
		return
	}
	s.audit(r, auth.UserEmail(r.Context()), "device.metadata", id, fmt.Sprintf("role=%s retired=%d", roleOv, retired))
	s.handleUIDeviceDetail(w, r)
}

func (s *Server) handleUISoftware(w http.ResponseWriter, r *http.Request) {
	rows, err := s.db.QueryContext(r.Context(), `
		SELECT c.id, c.name, c.version, c.publisher, c.arch, c.is_component,
		       SUM(CASE WHEN ds.scope = 'machine' THEN 1 ELSE 0 END) AS machine_cnt,
		       SUM(CASE WHEN ds.scope = 'user' THEN 1 ELSE 0 END) AS user_cnt,
		       COUNT(DISTINCT ds.device_id) AS dev_cnt,
		       GROUP_CONCAT(DISTINCT ds.device_id) AS dev_ids
		FROM software_catalog c
		JOIN device_software ds ON ds.software_id = c.id
		GROUP BY c.id
		ORDER BY c.name ASC, c.version DESC`)
	if err != nil {
		writeJSONErr(w, http.StatusInternalServerError, "Database error")
		return
	}
	defer func() { _ = rows.Close() }()

	type swItem struct {
		ID          int64    `json:"id"`
		Name        string   `json:"name"`
		Version     string   `json:"version"`
		Publisher   string   `json:"publisher"`
		Arch        string   `json:"arch"`
		IsRuntime   bool     `json:"isRuntime"`
		Machine     int      `json:"machine"`
		User        int      `json:"user"`
		DeviceCount int      `json:"deviceCount"`
		DeviceIDs   []string `json:"deviceIds"`
	}
	items := []swItem{}
	for rows.Next() {
		var it swItem
		var comp int
		var devIDs sql.NullString
		if rows.Scan(&it.ID, &it.Name, &it.Version, &it.Publisher, &it.Arch, &comp, &it.Machine, &it.User, &it.DeviceCount, &devIDs) == nil {
			it.IsRuntime = comp == 1
			it.DeviceIDs = []string{}
			if devIDs.Valid && devIDs.String != "" {
				it.DeviceIDs = strings.Split(devIDs.String, ",")
			}
			items = append(items, it)
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items})
}

func (s *Server) handleUIUsers(w http.ResponseWriter, r *http.Request) {
	subnets, err := s.loadSubnets(r)
	if err != nil {
		writeJSONErr(w, http.StatusInternalServerError, "Database error")
		return
	}
	type uDev struct {
		ID          string `json:"id"`
		Hostname    string `json:"hostname"`
		Role        string `json:"role"`
		Building    string `json:"building"`
		Room        string `json:"room"`
		LastUse     string `json:"lastUse"`
		Logons      int    `json:"logons"`
		Primary     bool   `json:"primary"`
		IsShared    bool   `json:"isShared"`
		Status      string `json:"status"`
		RawUsername string `json:"rawUsername"`
	}
	type uApp struct {
		DeviceID string `json:"deviceId"`
		Hostname string `json:"hostname"`
		Name     string `json:"name"`
		Version  string `json:"version"`
	}
	type uEntry struct {
		Username     string   `json:"username"`
		Short        string   `json:"short"`
		Aliases      []string `json:"aliases"`
		DeviceCount  int      `json:"deviceCount"`
		PrimaryCount int      `json:"primaryCount"`
		AppCount     int      `json:"appCount"`
		LastUse      string   `json:"lastUse"`
		Devices      []uDev   `json:"devices"`
		Apps         []uApp   `json:"apps"`
	}

	profileCounts := s.loadProfileCounts(r)
	now := time.Now().UTC()
	rows, err := s.db.QueryContext(r.Context(), `
		SELECT COALESCE(NULLIF(p.canonical_user,''), lower(p.username)) AS canon,
		       p.username, d.id, d.hostname, COALESCE(d.role_override, d.role_detected),
		       COALESCE(d.primary_ip,''), d.room, COALESCE(p.last_use_at,''), p.recent_logon_count,
		       CASE WHEN COALESCE(d.primary_user_override, d.primary_user_computed,'') = p.username THEN 1 ELSE 0 END,
		       d.last_seen_at, d.retired
		FROM device_profiles p
		JOIN devices d ON d.id = p.device_id
		WHERE p.is_ignored = 0
		ORDER BY p.last_use_at DESC`)
	if err != nil {
		writeJSONErr(w, http.StatusInternalServerError, "Database error")
		return
	}
	userMap := make(map[string]*uEntry)
	seenUserDev := make(map[string]map[string]bool)
	seenUserAlias := make(map[string]map[string]bool)
	rawToCanon := make(map[string]string)

	for rows.Next() {
		var canon, rawU, devID, host, role, ip, room, lastUse, lastSeen string
		var logons, prim, ret int
		if rows.Scan(&canon, &rawU, &devID, &host, &role, &ip, &room, &lastUse, &logons, &prim, &lastSeen, &ret) != nil {
			continue
		}
		u, ok := userMap[canon]
		if !ok {
			u = &uEntry{Username: canon, Short: shortUser(canon), Aliases: []string{}, Devices: []uDev{}, Apps: []uApp{}}
			userMap[canon] = u
			seenUserDev[canon] = make(map[string]bool)
			seenUserAlias[canon] = make(map[string]bool)
		}
		rawToCanon[strings.ToLower(rawU)] = canon
		if !seenUserAlias[canon][rawU] {
			seenUserAlias[canon][rawU] = true
			u.Aliases = append(u.Aliases, rawU)
		}
		if lastUse > u.LastUse {
			u.LastUse = lastUse
		}
		if !seenUserDev[canon][devID] {
			seenUserDev[canon][devID] = true
			isPrim := prim == 1
			if isPrim {
				u.PrimaryCount++
			}
			u.Devices = append(u.Devices, uDev{
				ID: devID, Hostname: host, Role: role, Building: matchBuilding(ip, subnets),
				Room: room, LastUse: lastUse, Logons: logons, Primary: isPrim,
				IsShared: profileCounts[devID] >= 3 || role == "lab",
				Status:   computeStatus(lastSeen, ret == 1, now), RawUsername: rawU,
			})
		}
	}
	_ = rows.Close()

	if aRows, err := s.db.QueryContext(r.Context(), `
		SELECT lower(ds.install_user), d.id, d.hostname, c.name, c.version
		FROM device_software ds
		JOIN devices d ON d.id = ds.device_id
		JOIN software_catalog c ON c.id = ds.software_id
		WHERE ds.scope = 'user' AND ds.install_user <> ''
		ORDER BY lower(c.name), d.hostname`); err == nil {
		for aRows.Next() {
			var rawU, devID, host, name, ver string
			if aRows.Scan(&rawU, &devID, &host, &name, &ver) == nil {
				if canon, ok := rawToCanon[rawU]; ok {
					u := userMap[canon]
					u.Apps = append(u.Apps, uApp{DeviceID: devID, Hostname: host, Name: name, Version: ver})
				}
			}
		}
		_ = aRows.Close()
	}

	users := make([]uEntry, 0, len(userMap))
	for _, u := range userMap {
		sort.Strings(u.Aliases)
		u.DeviceCount = len(u.Devices)
		u.AppCount = len(u.Apps)
		users = append(users, *u)
	}
	sort.Slice(users, func(i, j int) bool {
		return strings.ToLower(users[i].Short) < strings.ToLower(users[j].Short)
	})
	writeJSON(w, http.StatusOK, map[string]any{"users": users})
}

func (s *Server) handleUINetwork(w http.ResponseWriter, r *http.Request) {
	devs, err := s.netStore.ListDevices(r.Context())
	if err != nil {
		writeJSONErr(w, http.StatusInternalServerError, "Database error")
		return
	}
	aps, err := s.netStore.ListAPs(r.Context(), 0)
	if err != nil {
		writeJSONErr(w, http.StatusInternalServerError, "Database error")
		return
	}
	results := []network.MACSighting{}
	if q := strings.TrimSpace(r.URL.Query().Get("q")); q != "" {
		if raw, err := s.netStore.SearchSightings(r.Context(), q, 150); err == nil {
			results = nonNil(raw)
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"devices": toUINetDevices(devs),
		"aps":     nonNil(aps),
		"results": results,
		"polling": s.netPoller != nil && s.netPoller.IsRunning(),
	})
}

func (s *Server) handleUINetworkDetail(w http.ResponseWriter, r *http.Request) {
	id, err := parseID(r.PathValue("id"))
	if err != nil {
		writeJSONErr(w, http.StatusNotFound, "Not found")
		return
	}
	dev, err := s.netStore.GetDevice(r.Context(), id)
	if err != nil {
		writeJSONErr(w, http.StatusNotFound, "Network device not found")
		return
	}

	uiDev := uiNetDevice{Device: dev, DisplayName: dev.DisplayName()}
	if dev.Kind == network.KindSwitch {
		rawPorts, err := s.netStore.ListPorts(r.Context(), dev.ID)
		if err != nil {
			writeJSONErr(w, http.StatusInternalServerError, "Database error")
			return
		}
		topo, _ := s.netStore.BuildTopology(r.Context(), false)
		allSightings, _ := s.netStore.ListDeviceSightings(r.Context(), dev.ID, network.KindSwitch, 2000)
		byIf := make(map[int][]network.MACSighting)
		byName := make(map[string][]network.MACSighting)
		for _, m := range allSightings {
			if m.IfIndex > 0 {
				byIf[m.IfIndex] = append(byIf[m.IfIndex], m)
			}
			if m.PortName != "" {
				byName[m.PortName] = append(byName[m.PortName], m)
			}
		}
		type uiPort struct {
			network.Port
			Role         string                `json:"role"`
			PeerDeviceID int64                 `json:"peerDeviceId,omitempty"`
			PeerName     string                `json:"peerName,omitempty"`
			Sightings    []network.MACSighting `json:"sightings"`
		}
		ports := make([]uiPort, 0, len(rawPorts))
		for _, pt := range rawPorts {
			role := network.PortRoleAccess
			var peerID int64
			var peerName string
			if topo != nil {
				if cl, ok := topo.PortRoles[fmt.Sprintf("%d:%d", dev.ID, pt.IfIndex)]; ok {
					role, peerID, peerName = cl.Role, cl.PeerDeviceID, cl.PeerName
				}
			} else if pt.IsUplink {
				role = network.PortRoleUplink
			}
			sList := byIf[pt.IfIndex]
			if len(sList) == 0 {
				sList = byName[pt.IfName]
			}
			ports = append(ports, uiPort{
				Port: pt, Role: role, PeerDeviceID: peerID, PeerName: peerName, Sightings: nonNil(sList),
			})
		}
		writeJSON(w, http.StatusOK, map[string]any{"device": uiDev, "ports": ports})
		return
	}

	rawAPs, _ := s.netStore.ListAPs(r.Context(), dev.ID)
	rawClients, _ := s.netStore.ListDeviceSightings(r.Context(), dev.ID, "wireless", 500)
	writeJSON(w, http.StatusOK, map[string]any{
		"device":  uiDev,
		"aps":     nonNil(rawAPs),
		"clients": nonNil(rawClients),
	})
}

func (s *Server) handleUINetworkTopology(w http.ResponseWriter, r *http.Request) {
	showAPs := r.URL.Query().Get("aps") == "1"
	topo, err := s.netStore.BuildTopology(r.Context(), showAPs)
	if err != nil {
		writeJSONErr(w, http.StatusInternalServerError, "Database error")
		return
	}
	nodeByKey := make(map[string]network.TopoNode, len(topo.Nodes))
	for _, n := range topo.Nodes {
		nodeByKey[n.Key] = n
	}
	type uiEdge struct {
		FromKey   string  `json:"fromKey"`
		ToKey     string  `json:"toKey"`
		X1        float64 `json:"x1"`
		Y1        float64 `json:"y1"`
		X2        float64 `json:"x2"`
		Y2        float64 `json:"y2"`
		LX        float64 `json:"lx"`
		LY        float64 `json:"ly"`
		LabelW    float64 `json:"labelW"`
		Path      string  `json:"path"`
		Label     string  `json:"label"`
		Detail    string  `json:"detail"`
		Kind      string  `json:"kind"`
		SpeedMbps int     `json:"speedMbps"`
	}
	edges := make([]uiEdge, 0, len(topo.Edges))
	for _, e := range topo.Edges {
		a, okA := nodeByKey[e.FromKey]
		b, okB := nodeByKey[e.ToKey]
		if !okA || !okB {
			continue
		}
		x1, y1 := a.X+a.Width, a.Y+a.Height/2
		x2, y2 := b.X, b.Y+b.Height/2
		busX := x1 + 28
		if x2-x1 < 60 {
			busX = (x1 + x2) / 2
		}
		lw := max(float64(len(e.Label))*6.5+14, 36)
		edges = append(edges, uiEdge{
			FromKey: e.FromKey, ToKey: e.ToKey,
			X1: x1, Y1: y1, X2: x2, Y2: y2, LX: (busX + x2) / 2, LY: y2, LabelW: lw,
			Path:  fmt.Sprintf("M %.1f %.1f L %.1f %.1f L %.1f %.1f L %.1f %.1f", x1, y1, busX, y1, busX, y2, x2, y2),
			Label: e.Label, Detail: e.Detail, Kind: e.Kind, SpeedMbps: e.SpeedMbps,
		})
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"nodes": topo.Nodes, "edges": edges, "width": topo.Width, "height": topo.Height, "showAps": showAPs,
	})
}

func (s *Server) handleUINetworkEndpoints(w http.ResponseWriter, r *http.Request) {
	all, sum, err := s.netStore.ListEndpoints(r.Context(), network.EndpointFilter{Scope: "all", Source: "all"})
	if err != nil {
		writeJSONErr(w, http.StatusInternalServerError, "Database error")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"endpoints": nonNil(all),
		"summary": map[string]any{
			"total": sum.Total, "managed": sum.Managed, "unmanaged": sum.Unmanaged,
			"wired": sum.Wired, "wireless": sum.Wireless, "arpOnly": sum.ARPOnly,
			"vlans": nonNil(sum.VLANs),
		},
	})
}

func (s *Server) handleUINetworkPollAll(w http.ResponseWriter, r *http.Request) {
	if s.netPoller == nil {
		writeJSONErr(w, http.StatusBadRequest, "Network poller not enabled")
		return
	}
	if s.netPoller.TriggerAsync(s.bgCtx()) {
		s.audit(r, auth.UserEmail(r.Context()), "network.poll_all", "", "manual trigger")
		writeJSON(w, http.StatusOK, map[string]any{"status": "started", "message": "Poll started in background"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"status": "running", "message": "Poll already running"})
}

func (s *Server) handleUINetworkPollOne(w http.ResponseWriter, r *http.Request) {
	id, err := parseID(r.PathValue("id"))
	if err != nil {
		writeJSONErr(w, http.StatusBadRequest, "Invalid device ID")
		return
	}
	if s.netPoller == nil {
		writeJSONErr(w, http.StatusBadRequest, "Network poller not enabled")
		return
	}
	dev, err := s.netStore.GetDevice(r.Context(), id)
	if err != nil {
		writeJSONErr(w, http.StatusNotFound, "Network device not found")
		return
	}
	if err := s.netPoller.PollOne(r.Context(), dev); err != nil {
		s.audit(r, auth.UserEmail(r.Context()), "network.poll_one", dev.Host, err.Error())
		writeJSONErr(w, http.StatusBadGateway, err.Error())
		return
	}
	s.audit(r, auth.UserEmail(r.Context()), "network.poll_one", dev.Host, "ok")
	writeJSON(w, http.StatusOK, map[string]any{"status": "ok", "message": "Poll completed"})
}

func (s *Server) handleUIQuarantine(w http.ResponseWriter, r *http.Request) {
	type qRow struct {
		ID         int64  `json:"id"`
		ReceivedAt string `json:"receivedAt"`
		Hostname   string `json:"hostname"`
		UUID       string `json:"uuid"`
		Serial     string `json:"serial"`
		Reason     string `json:"reason"`
	}
	items := []qRow{}
	if rows, err := s.db.QueryContext(r.Context(), `
		SELECT id, received_at, hostname, COALESCE(smbios_uuid,''), COALESCE(serial,''), reason
		FROM ingest_quarantine WHERE resolved_at IS NULL ORDER BY received_at DESC`); err == nil {
		for rows.Next() {
			var q qRow
			if rows.Scan(&q.ID, &q.ReceivedAt, &q.Hostname, &q.UUID, &q.Serial, &q.Reason) == nil {
				items = append(items, q)
			}
		}
		_ = rows.Close()
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items})
}

func (s *Server) handleUIQuarantineAcceptNew(w http.ResponseWriter, r *http.Request) {
	id, err := parseID(r.PathValue("id"))
	if err != nil {
		writeJSONErr(w, http.StatusBadRequest, "Invalid ID")
		return
	}
	devID, err := s.ingest.AcceptQuarantineAsNew(r.Context(), id, auth.UserEmail(r.Context()))
	if err != nil {
		writeJSONErr(w, http.StatusBadRequest, "Could not accept device")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"deviceId": devID})
}

func (s *Server) handleUIQuarantineAssign(w http.ResponseWriter, r *http.Request) {
	id, err := parseID(r.PathValue("id"))
	if err != nil {
		writeJSONErr(w, http.StatusBadRequest, "Invalid ID")
		return
	}
	var req struct {
		DeviceID string `json:"deviceId"`
	}
	if !decodeJSON(w, r, &req) {
		return
	}
	devID := strings.TrimSpace(req.DeviceID)
	if devID == "" {
		writeJSONErr(w, http.StatusBadRequest, "Select a target device")
		return
	}
	if err := s.ingest.AssignQuarantineToDevice(r.Context(), id, devID, auth.UserEmail(r.Context())); err != nil {
		writeJSONErr(w, http.StatusBadRequest, "Could not assign report")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"deviceId": devID})
}

func (s *Server) handleUIQuarantineDismiss(w http.ResponseWriter, r *http.Request) {
	id, err := parseID(r.PathValue("id"))
	if err != nil {
		writeJSONErr(w, http.StatusBadRequest, "Invalid ID")
		return
	}
	if err := s.ingest.DismissQuarantine(r.Context(), id, auth.UserEmail(r.Context())); err != nil {
		writeJSONErr(w, http.StatusBadRequest, "Could not dismiss entry")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleUISettings(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	subnets, err := s.loadSubnets(r)
	if err != nil {
		writeJSONErr(w, http.StatusInternalServerError, "Database error")
		return
	}
	outSubnets := make([]map[string]any, 0, len(subnets))
	for _, sn := range subnets {
		outSubnets = append(outSubnets, map[string]any{"id": sn.ID, "cidr": sn.CIDR, "vlan": sn.VLAN, "building": sn.Building, "label": sn.Label})
	}

	type tokRow struct {
		ID        string `json:"id"`
		Label     string `json:"label"`
		Prefix    string `json:"prefix"`
		CreatedAt string `json:"createdAt"`
		LastUsed  string `json:"lastUsed"`
		RevokedAt string `json:"revokedAt"`
	}
	tokens := []tokRow{}
	if rows, err := s.db.QueryContext(ctx, `SELECT id, label, token_prefix, created_at, COALESCE(last_used_at,''), COALESCE(revoked_at,'') FROM ingest_tokens ORDER BY revoked_at IS NOT NULL, created_at DESC`); err == nil {
		for rows.Next() {
			var t tokRow
			if rows.Scan(&t.ID, &t.Label, &t.Prefix, &t.CreatedAt, &t.LastUsed, &t.RevokedAt) == nil {
				tokens = append(tokens, t)
			}
		}
		_ = rows.Close()
	}

	type igRow struct {
		ID      int64  `json:"id"`
		Pattern string `json:"pattern"`
		Reason  string `json:"reason"`
	}
	ignored := []igRow{}
	if rows, err := s.db.QueryContext(ctx, `SELECT id, pattern, reason FROM ignored_users ORDER BY pattern`); err == nil {
		for rows.Next() {
			var ig igRow
			if rows.Scan(&ig.ID, &ig.Pattern, &ig.Reason) == nil {
				ignored = append(ignored, ig)
			}
		}
		_ = rows.Close()
	}

	rawEOL, _ := s.loadEOLRules(r)
	eolRules := make([]map[string]any, 0, len(rawEOL))
	for _, e := range rawEOL {
		eolRules = append(eolRules, map[string]any{"id": e.ID, "platform": e.Platform, "osMatch": e.OSMatch, "build": e.Build, "isEol": e.IsEOL, "note": e.Note})
	}

	type adminRow struct {
		ID      int64  `json:"id"`
		Email   string `json:"email"`
		AddedBy string `json:"addedBy"`
		At      string `json:"at"`
	}
	admins := []adminRow{}
	if rows, err := s.db.QueryContext(ctx, `SELECT id, email, added_by, created_at FROM admin_users ORDER BY email`); err == nil {
		for rows.Next() {
			var a adminRow
			if rows.Scan(&a.ID, &a.Email, &a.AddedBy, &a.At) == nil {
				admins = append(admins, a)
			}
		}
		_ = rows.Close()
	}

	rawNet, _ := s.netStore.ListDevices(ctx)
	snmpProfiles, szProfiles := s.configuredProfileNames()
	rawAliases, _ := ingest.LoadUserAliasRules(ctx, s.db)
	aliases := make([]map[string]any, 0, len(rawAliases))
	for _, a := range rawAliases {
		aliases = append(aliases, map[string]any{"id": a.ID, "kind": a.Kind, "pattern": a.Pattern, "target": a.Target, "note": a.Note})
	}
	st := intune.GetSyncState(ctx, s.db)

	writeJSON(w, http.StatusOK, map[string]any{
		"subnets":          outSubnets,
		"networkDevices":   toUINetDevices(rawNet),
		"snmpProfiles":     nonNil(snmpProfiles),
		"szProfiles":       nonNil(szProfiles),
		"netPollMin":       s.cfg.NetPollIntervalMinutes,
		"intuneConfigured": s.cfg.IntuneConfigured(),
		"intunePollMin":    s.cfg.IntunePollIntervalMin,
		"intuneState": map[string]any{
			"lastAttemptAt": st.LastAttemptAt, "lastSuccessAt": st.LastSuccessAt, "lastError": st.LastError,
			"devicesSeen": st.DevicesSeen, "devicesSynced": st.DevicesSynced, "devicesSkipped": st.DevicesSkipped,
		},
		"userAliases": aliases, "tokens": tokens, "ignoredUsers": ignored, "admins": admins, "eolRules": eolRules,
		"retentionAll": s.cfg.RetentionAllDays, "retentionDay": s.cfg.RetentionDailyDays, "retentionWk": s.cfg.RetentionWeeklyDays,
	})
}

func (s *Server) handleUIAddSubnet(w http.ResponseWriter, r *http.Request) {
	var req struct{ CIDR, VLAN, Building, Label string }
	if !decodeJSON(w, r, &req) {
		return
	}
	cidr := strings.TrimSpace(req.CIDR)
	if _, err := netip.ParsePrefix(cidr); err != nil {
		writeJSONErr(w, http.StatusBadRequest, "Invalid CIDR prefix")
		return
	}
	bldg, label := strings.TrimSpace(req.Building), strings.TrimSpace(req.Label)
	if bldg == "" || label == "" {
		writeJSONErr(w, http.StatusBadRequest, "Building and label are required")
		return
	}
	if _, err := s.db.ExecContext(r.Context(), `INSERT OR REPLACE INTO subnets (cidr, vlan, building, label) VALUES (?, ?, ?, ?)`,
		cidr, strings.TrimSpace(req.VLAN), bldg, label); err != nil {
		writeJSONErr(w, http.StatusInternalServerError, "Could not save subnet")
		return
	}
	s.audit(r, auth.UserEmail(r.Context()), "subnet.save", cidr, bldg+" / "+label)
	s.handleUISettings(w, r)
}

func (s *Server) handleUIDeleteSubnet(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if _, err := s.db.ExecContext(r.Context(), `DELETE FROM subnets WHERE id = ?`, id); err != nil {
		writeJSONErr(w, http.StatusInternalServerError, "Could not delete subnet")
		return
	}
	s.audit(r, auth.UserEmail(r.Context()), "subnet.delete", id, "")
	s.handleUISettings(w, r)
}

func (s *Server) handleUIAddNetworkDevice(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Name, Host, Kind, Profile, Building, ModelHint string
		Port                                           int
	}
	if !decodeJSON(w, r, &req) {
		return
	}
	if _, err := s.netStore.AddDevice(r.Context(), network.Device{
		Name: req.Name, Host: req.Host, Kind: req.Kind, Profile: req.Profile,
		Port: req.Port, Building: req.Building, ModelHint: req.ModelHint,
	}); err != nil {
		writeJSONErr(w, http.StatusBadRequest, "Could not add network device")
		return
	}
	s.audit(r, auth.UserEmail(r.Context()), "network_device.add", req.Host, req.Kind)
	s.handleUISettings(w, r)
}

func (s *Server) handleUIToggleNetworkDevice(w http.ResponseWriter, r *http.Request) {
	if id, err := parseID(r.PathValue("id")); err == nil {
		_ = s.netStore.ToggleDevice(r.Context(), id)
		s.audit(r, auth.UserEmail(r.Context()), "network_device.toggle", strconv.FormatInt(id, 10), "")
	}
	s.handleUISettings(w, r)
}

func (s *Server) handleUIDeleteNetworkDevice(w http.ResponseWriter, r *http.Request) {
	if id, err := parseID(r.PathValue("id")); err == nil {
		_ = s.netStore.DeleteDevice(r.Context(), id)
		s.audit(r, auth.UserEmail(r.Context()), "network_device.delete", strconv.FormatInt(id, 10), "")
	}
	s.handleUISettings(w, r)
}

func (s *Server) handleUIIntuneSync(w http.ResponseWriter, r *http.Request) {
	if s.intunePoller == nil || !s.intunePoller.Configured() {
		writeJSONErr(w, http.StatusBadRequest, "Intune sync is not configured")
		return
	}
	s.intunePoller.TriggerAsync(s.bgCtx())
	s.audit(r, auth.UserEmail(r.Context()), "intune.sync", "", "manual trigger")
	writeJSON(w, http.StatusOK, map[string]any{"status": "started"})
}

func (s *Server) handleUICreateToken(w http.ResponseWriter, r *http.Request) {
	var req struct{ Label string }
	if !decodeJSON(w, r, &req) {
		return
	}
	label := strings.TrimSpace(req.Label)
	if label == "" {
		writeJSONErr(w, http.StatusBadRequest, "Token label is required")
		return
	}
	_, plaintext, _, err := s.ingest.CreateToken(r.Context(), label, auth.UserEmail(r.Context()))
	if err != nil {
		writeJSONErr(w, http.StatusInternalServerError, "Could not create token")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"token": plaintext, "label": label})
}

func (s *Server) handleUIRevokeToken(w http.ResponseWriter, r *http.Request) {
	if err := s.ingest.RevokeToken(r.Context(), r.PathValue("id"), auth.UserEmail(r.Context())); err != nil {
		writeJSONErr(w, http.StatusBadRequest, "Could not revoke token")
		return
	}
	s.handleUISettings(w, r)
}

func (s *Server) handleUIAddAdmin(w http.ResponseWriter, r *http.Request) {
	var req struct{ Email string }
	if !decodeJSON(w, r, &req) {
		return
	}
	email := strings.ToLower(strings.TrimSpace(req.Email))
	if email == "" || !strings.Contains(email, "@") {
		writeJSONErr(w, http.StatusBadRequest, "Valid email required")
		return
	}
	_, _ = s.db.ExecContext(r.Context(), `INSERT OR IGNORE INTO admin_users (email, added_by, created_at) VALUES (?, ?, ?)`,
		email, auth.UserEmail(r.Context()), time.Now().UTC().Format(time.RFC3339))
	s.audit(r, auth.UserEmail(r.Context()), "admin.add", email, "")
	s.handleUISettings(w, r)
}

func (s *Server) handleUIDeleteAdmin(w http.ResponseWriter, r *http.Request) {
	id, err := parseID(r.PathValue("id"))
	if err != nil {
		writeJSONErr(w, http.StatusBadRequest, "Invalid admin ID")
		return
	}
	actor := strings.ToLower(auth.UserEmail(r.Context()))
	var targetEmail string
	if err := s.db.QueryRowContext(r.Context(), `SELECT lower(email) FROM admin_users WHERE id = ?`, id).Scan(&targetEmail); err != nil {
		writeJSONErr(w, http.StatusNotFound, "Admin not found")
		return
	}
	if targetEmail == actor {
		writeJSONErr(w, http.StatusBadRequest, "Cannot remove yourself")
		return
	}
	var total int
	_ = s.db.QueryRowContext(r.Context(), `SELECT COUNT(1) FROM admin_users`).Scan(&total)
	if total <= 1 {
		writeJSONErr(w, http.StatusBadRequest, "Cannot remove last admin")
		return
	}
	_, _ = s.db.ExecContext(r.Context(), `DELETE FROM admin_users WHERE id = ?`, id)
	s.audit(r, actor, "admin.remove", targetEmail, "")
	s.handleUISettings(w, r)
}

func (s *Server) handleUIAddEOLRule(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Platform string `json:"platform"`
		OSMatch  string `json:"osMatch"`
		Build    string `json:"build"`
		Note     string `json:"note"`
	}
	if !decodeJSON(w, r, &req) {
		return
	}
	p := strings.ToLower(strings.TrimSpace(req.Platform))
	if p == "" {
		p = "windows"
	}
	m, b := strings.ToLower(strings.TrimSpace(req.OSMatch)), strings.TrimSpace(req.Build)
	if m == "" || b == "" {
		writeJSONErr(w, http.StatusBadRequest, "OS match and build are required")
		return
	}
	_, err := s.db.ExecContext(r.Context(), `
		INSERT OR REPLACE INTO os_lifecycle_rules (platform, os_match, build, is_eol, note, updated_at)
		VALUES (?, ?, ?, 1, ?, ?)`, p, m, b, strings.TrimSpace(req.Note), time.Now().UTC().Format(time.RFC3339))
	if err != nil {
		writeJSONErr(w, http.StatusInternalServerError, "Could not save rule")
		return
	}
	s.audit(r, auth.UserEmail(r.Context()), "eol_rule.save", p+":"+m+":"+b, req.Note)
	s.handleUISettings(w, r)
}

func (s *Server) handleUIToggleEOLRule(w http.ResponseWriter, r *http.Request) {
	id, err := parseID(r.PathValue("id"))
	if err != nil {
		writeJSONErr(w, http.StatusBadRequest, "Invalid rule ID")
		return
	}
	_, _ = s.db.ExecContext(r.Context(), `UPDATE os_lifecycle_rules SET is_eol = CASE WHEN is_eol = 1 THEN 0 ELSE 1 END, updated_at = ? WHERE id = ?`,
		time.Now().UTC().Format(time.RFC3339), id)
	s.audit(r, auth.UserEmail(r.Context()), "eol_rule.toggle", fmt.Sprint(id), "")
	s.handleUISettings(w, r)
}

func (s *Server) handleUIDeleteEOLRule(w http.ResponseWriter, r *http.Request) {
	if id, err := parseID(r.PathValue("id")); err == nil {
		_, _ = s.db.ExecContext(r.Context(), `DELETE FROM os_lifecycle_rules WHERE id = ?`, id)
		s.audit(r, auth.UserEmail(r.Context()), "eol_rule.delete", fmt.Sprint(id), "")
	}
	s.handleUISettings(w, r)
}

func (s *Server) handleUIAddIgnoredUser(w http.ResponseWriter, r *http.Request) {
	var req struct{ Pattern, Reason string }
	if !decodeJSON(w, r, &req) {
		return
	}
	pat := strings.TrimSpace(req.Pattern)
	if err := ingest.ValidateIgnorePattern(pat); err != nil {
		writeJSONErr(w, http.StatusBadRequest, "Invalid pattern")
		return
	}
	_, _ = s.db.ExecContext(r.Context(), `INSERT OR IGNORE INTO ignored_users (pattern, reason, created_at) VALUES (?, ?, ?)`,
		pat, strings.TrimSpace(req.Reason), time.Now().UTC().Format(time.RFC3339))
	_ = s.ingest.RecomputeIgnoredProfiles(r.Context())
	s.audit(r, auth.UserEmail(r.Context()), "ignored_user.add", pat, req.Reason)
	s.handleUISettings(w, r)
}

func (s *Server) handleUIDeleteIgnoredUser(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	_, _ = s.db.ExecContext(r.Context(), `DELETE FROM ignored_users WHERE id = ?`, id)
	_ = s.ingest.RecomputeIgnoredProfiles(r.Context())
	s.audit(r, auth.UserEmail(r.Context()), "ignored_user.delete", id, "")
	s.handleUISettings(w, r)
}

func (s *Server) handleUIAddUserAlias(w http.ResponseWriter, r *http.Request) {
	var req struct{ Kind, Pattern, Target, Note string }
	if !decodeJSON(w, r, &req) {
		return
	}
	if err := s.ingest.AddUserAlias(r.Context(), req.Kind, req.Pattern, req.Target, req.Note); err != nil {
		writeJSONErr(w, http.StatusBadRequest, "Could not add user alias")
		return
	}
	s.audit(r, auth.UserEmail(r.Context()), "user_alias.add", req.Kind+":"+req.Pattern, req.Target)
	s.handleUISettings(w, r)
}

func (s *Server) handleUIDeleteUserAlias(w http.ResponseWriter, r *http.Request) {
	if id, err := parseID(r.PathValue("id")); err == nil {
		_ = s.ingest.DeleteUserAlias(r.Context(), id)
		s.audit(r, auth.UserEmail(r.Context()), "user_alias.delete", fmt.Sprint(id), "")
	}
	s.handleUISettings(w, r)
}
