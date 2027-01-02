package web

import (
	"context"
	"database/sql"
	"embed"
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"net/http"
	"net/netip"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/wesleydeal/netgather/internal/auth"
	"github.com/wesleydeal/netgather/internal/config"
	"github.com/wesleydeal/netgather/internal/ingest"
	"github.com/wesleydeal/netgather/internal/intune"
	"github.com/wesleydeal/netgather/internal/network"
)

//go:embed static/fonts static/spa
var embeddedFS embed.FS

type Server struct {
	cfg          config.Config
	db           *sql.DB
	auth         *auth.Authenticator
	limiter      *auth.RateLimiter
	auditLimiter *auth.RateLimiter
	ingest       *ingest.Service
	netStore     *network.Store
	netPoller    *network.Poller
	intunePoller *intune.Poller
	pollCtx      context.Context
	logger       *slog.Logger
}

func NewServer(cfg config.Config, db *sql.DB, svc *ingest.Service, logger *slog.Logger) (*Server, error) {
	if logger == nil {
		logger = slog.Default()
	}
	s := &Server{
		cfg:          cfg,
		db:           db,
		auth:         auth.New(cfg, svc.IsAdmin),
		limiter:      auth.NewRateLimiter(cfg.IngestRateLimitPerMin, time.Minute),
		auditLimiter: auth.NewRateLimiter(20, time.Minute),
		ingest:       svc,
		netStore:     network.NewStore(db),
		pollCtx:      context.Background(),
		logger:       logger,
	}

	return s, nil
}

func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()

	// Unauthenticated health probe
	mux.HandleFunc("GET /healthz", s.handleHealthz)

	// Static vendored assets (fonts, CSS, JS) served with immutable caching to eliminate reload/FOUC on clicks.
	staticSub, err := fs.Sub(embeddedFS, "static")
	if err != nil {
		panic(err)
	}
	fileSrv := http.StripPrefix("/static/", http.FileServer(http.FS(staticSub)))
	mux.Handle("GET /static/", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
		fileSrv.ServeHTTP(w, r)
	}))

	// Agent ingest endpoint (bypasses central SSO; uses RFC1918 + rate limit + bearer token)
	mux.HandleFunc("POST /api/v1/ingest", s.handleIngest)

	// Read-only internal service API (dedicated bearer token; disabled when unset)
	mux.HandleFunc("GET /api/v1/users/devices", s.handleAPIUserDevices)
	mux.HandleFunc("GET /api/v1/devices/lookup", s.handleAPIDeviceLookup)

	// Admin UI (protected by proxy proof + email allowlist + CSRF)
	admin := http.NewServeMux()
	s.registerUIAPI(admin)
	admin.HandleFunc("GET /{$}", s.handleSPA)
	admin.HandleFunc("GET /devices", s.handleSPA)
	admin.HandleFunc("GET /devices.csv", s.handleDevicesCSV)
	admin.HandleFunc("GET /devices/{id}", s.handleSPA)

	admin.HandleFunc("GET /software", s.handleSPA)
	admin.HandleFunc("GET /users", s.handleSPA)
	admin.HandleFunc("GET /network", s.handleSPA)
	admin.HandleFunc("GET /network/topology", s.handleSPA)
	admin.HandleFunc("GET /network/endpoints", s.handleSPA)
	admin.HandleFunc("GET /network/{id}", s.handleSPA)

	admin.HandleFunc("GET /quarantine", s.handleSPA)

	admin.HandleFunc("GET /settings", s.handleSPA)

	mux.Handle("/", s.auth.RequireAdmin(admin))
	return s.securityHeaders(mux)
}

func (s *Server) securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Referrer-Policy", "same-origin")
		next.ServeHTTP(w, r)
	})
}

func (s *Server) handleSPA(w http.ResponseWriter, r *http.Request) {
	b, err := embeddedFS.ReadFile("static/spa/index.html")
	if err != nil {
		http.Error(w, "UI bundle not found", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	_, _ = w.Write(b)
}

func (s *Server) handleHealthz(w http.ResponseWriter, r *http.Request) {
	if err := s.db.PingContext(r.Context()); err != nil {
		http.Error(w, "unhealthy", http.StatusServiceUnavailable)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write([]byte(`{"status":"ok"}`))
}

func (s *Server) handleIngest(w http.ResponseWriter, r *http.Request) {
	ip, err := s.auth.ClientIPStrict(r)
	if err != nil {
		if errors.Is(err, auth.ErrMissingProxyProof) {
			s.auditRateLimited(r, "ingest", "rejected_proof", "proxy", "missing/invalid proxy proof")
			http.Error(w, "Unauthorized", http.StatusUnauthorized)
			return
		}
		s.auditRateLimited(r, "ingest", "rejected_ip", "invalid", "missing/ambiguous forwarded IP")
		http.Error(w, "Forbidden", http.StatusForbidden)
		return
	}
	if s.cfg.IngestRequireRFC1918 && !auth.IsRFC1918(ip, s.cfg.DevMode) {
		s.auditRateLimited(r, "ingest", "rejected_ip", ip.String(), "non-RFC1918 source")
		http.Error(w, "Forbidden", http.StatusForbidden)
		return
	}

	rateKey := ip.String()
	if !s.limiter.Allow(rateKey, time.Now()) {
		http.Error(w, "Too Many Requests", http.StatusTooManyRequests)
		return
	}

	tok := extractBearer(r.Header.Get("Authorization"))
	_, ok, err := s.ingest.VerifyAndTouchToken(r.Context(), tok)
	if err != nil {
		s.logger.Error("verify ingest token", "err", err)
		http.Error(w, "Internal Server Error", http.StatusInternalServerError)
		return
	}
	if !ok {
		s.auditRateLimited(r, "ingest", "rejected_token", ip.String(), "missing/invalid/revoked token")
		http.Error(w, "Unauthorized", http.StatusUnauthorized)
		return
	}

	r.Body = http.MaxBytesReader(w, r.Body, s.cfg.IngestMaxBodyBytes)
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	var payload ingest.Payload
	if err := dec.Decode(&payload); err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			http.Error(w, "Payload Too Large", http.StatusRequestEntityTooLarge)
			return
		}
		http.Error(w, "Bad Request: invalid JSON payload", http.StatusBadRequest)
		return
	}
	if err := dec.Decode(&struct{}{}); err != io.EOF {
		http.Error(w, "Bad Request: trailing data", http.StatusBadRequest)
		return
	}

	deviceID, err := s.ingest.Process(r.Context(), &payload, time.Now().UTC())
	if err != nil {
		var valErr ingest.ValidationError
		if errors.As(err, &valErr) {
			http.Error(w, "Bad Request: "+valErr.Msg, http.StatusBadRequest)
			return
		}
		var conflictErr ingest.IdentityConflictError
		if errors.As(err, &conflictErr) {
			s.logger.Warn("ingest report quarantined", "reason", conflictErr.Reason, "src", ip.String())
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusConflict)
			_ = json.NewEncoder(w).Encode(map[string]string{
				"status": "quarantined",
				"reason": "identity conflict",
			})
			return
		}
		s.logger.Error("process ingest report", "err", err)
		http.Error(w, "Internal Server Error", http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusAccepted)
	_ = json.NewEncoder(w).Encode(map[string]string{
		"status":    "accepted",
		"device_id": deviceID,
	})
}

func (s *Server) auditRateLimited(r *http.Request, actor, action, target, detail string) {
	if !s.auditLimiter.Allow(action+":"+target, time.Now()) {
		return
	}
	s.audit(r, actor, action, target, detail)
}

func extractBearer(h string) string {
	const prefix = "Bearer "
	if len(h) > len(prefix) && strings.EqualFold(h[:len(prefix)], prefix) {
		return strings.TrimSpace(h[len(prefix):])
	}
	return ""
}

func (s *Server) audit(r *http.Request, actor, action, target, detail string) {
	_, _ = s.db.ExecContext(r.Context(), `
		INSERT INTO audit_log (created_at, actor, action, target, detail)
		VALUES (?, ?, ?, ?, ?)`,
		time.Now().UTC().Format(time.RFC3339), actor, action, target, detail,
	)
}

// ---- View models ----

type SubnetRow struct {
	ID       int64
	CIDR     string
	VLAN     string
	Building string
	Label    string
	Prefix   netip.Prefix
}

type EOLRule struct {
	ID       int64
	Platform string
	OSMatch  string
	Build    string
	IsEOL    bool
	Note     string
}

type DeviceSummary struct {
	ID                    string
	Platform              string
	Hostname              string
	FQDN                  string
	Domain                string
	Role                  string
	RoleDetected          string
	RoleOverride          string
	Status                string
	PrimaryUser           string
	CurrentUser           string
	Building              string
	Room                  string
	OSName                string
	OSVersion             string
	OSBuild               string
	IsEOL                 bool
	RAMBytes              int64
	DiskTotal             int64
	DiskFree              int64
	PrimaryIP             string
	PrimaryMAC            string
	Model                 string
	Serial                string
	SecureBoot            sql.NullInt64
	LatestKB              string
	LatestKBDate          string
	TimeOffsetMS          sql.NullFloat64
	TimeSyncOK            sql.NullInt64
	Retired               bool
	RetiredReporting      bool
	LastSeenAt            string
	IsVirtual             bool
	HypervisorHost        string
	HypervisorKind        string
	HypervisorHostID      string
	HypervisorName        string
	IntuneComplianceState string
	IntuneEncrypted       sql.NullInt64
	IntuneLastSyncAt      string
	Ownership             string
	DeviceCategory        string
	Manufacturer          string
	BootMode              string
	NetLoc                *network.LocationMatch
}

type SidebarCounts struct {
	Attention        int
	Total            int
	Active           int
	Stale            int
	Missing          int
	Retired          int
	RetiredReporting int
	Quarantine       int
	Desktops         int
	Servers          int
	Appliances       int
	Labs             int
	EOL              int
	NoSB             int
	StaleKB          int
	LowDisk          int
	ClockDrift       int
	Buildings        map[string]int
	Platforms        map[string]int
}

func (s *Server) loadSubnets(r *http.Request) ([]SubnetRow, error) {
	rows, err := s.db.QueryContext(r.Context(), `SELECT id, cidr, vlan, building, label FROM subnets ORDER BY building, cidr`)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []SubnetRow
	for rows.Next() {
		var sr SubnetRow
		if err := rows.Scan(&sr.ID, &sr.CIDR, &sr.VLAN, &sr.Building, &sr.Label); err != nil {
			return nil, err
		}
		if p, err := netip.ParsePrefix(sr.CIDR); err == nil {
			sr.Prefix = p
		}
		out = append(out, sr)
	}
	return out, rows.Err()
}

func matchBuilding(ip string, subnets []SubnetRow) string {
	addr, err := netip.ParseAddr(stripCIDR(ip))
	if err != nil {
		return ""
	}
	addr = addr.Unmap()
	bestBits := -1
	bestBldg := ""
	for _, sn := range subnets {
		if sn.Prefix.IsValid() && sn.Prefix.Contains(addr) && sn.Prefix.Bits() > bestBits {
			bestBits = sn.Prefix.Bits()
			bestBldg = sn.Building
		}
	}
	return bestBldg
}

func (s *Server) loadEOLRules(r *http.Request) ([]EOLRule, error) {
	rows, err := s.db.QueryContext(r.Context(), `SELECT id, platform, os_match, build, is_eol, note FROM os_lifecycle_rules ORDER BY platform, os_match, build`)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []EOLRule
	for rows.Next() {
		var er EOLRule
		var eolInt int
		if err := rows.Scan(&er.ID, &er.Platform, &er.OSMatch, &er.Build, &eolInt, &er.Note); err != nil {
			return nil, err
		}
		er.IsEOL = eolInt == 1
		out = append(out, er)
	}
	return out, rows.Err()
}

func matchesEOLRules(platform, osName, build string, rules []EOLRule) bool {
	p := strings.ToLower(strings.TrimSpace(platform))
	if p == "" {
		p = "windows"
	}
	n := strings.ToLower(strings.TrimSpace(osName))
	b := strings.TrimSpace(build)
	if b == "" {
		return false
	}
	for _, rule := range rules {
		if !rule.IsEOL {
			continue
		}
		rp := strings.ToLower(strings.TrimSpace(rule.Platform))
		if rp != "" && rp != "all" && rp != p {
			continue
		}
		if rule.Build != b {
			continue
		}
		m := strings.ToLower(strings.TrimSpace(rule.OSMatch))
		if m == "" || strings.Contains(n, m) {
			if p == "windows" && m == "windows 10" && (strings.Contains(n, "ltsc") || strings.Contains(n, "ltsb")) {
				continue
			}
			return true
		}
	}
	return false
}

func (s *Server) loadAllDevices(r *http.Request, subnets []SubnetRow) ([]DeviceSummary, SidebarCounts, error) {
	eolRules, err := s.loadEOLRules(r)
	if err != nil {
		return nil, SidebarCounts{}, err
	}

	counts := SidebarCounts{Buildings: make(map[string]int), Platforms: make(map[string]int)}
	_ = s.db.QueryRowContext(r.Context(), `SELECT COUNT(1) FROM ingest_quarantine WHERE resolved_at IS NULL`).Scan(&counts.Quarantine)

	rows, err := s.db.QueryContext(r.Context(), `
		SELECT id, platform, hostname, COALESCE(fqdn,''), COALESCE(domain,''), role_detected, COALESCE(role_override,''),
		       COALESCE(primary_user_override, primary_user_computed, ''), COALESCE(current_user,''),
		       room, COALESCE(os_name,''), COALESCE(os_version,''), COALESCE(os_build,''),
		       ram_bytes, disk_total_bytes, disk_free_bytes, COALESCE(primary_ip,''), COALESCE(primary_mac,''),
		       COALESCE(model,''), COALESCE(serial,''), secure_boot, COALESCE(latest_kb,''), COALESCE(latest_kb_date,''),
		       time_offset_ms, time_sync_ok, retired, last_seen_at, is_virtual, COALESCE(hypervisor_host,''), COALESCE(hypervisor_kind,''),
		       COALESCE(intune_compliance_state,''), intune_encrypted, COALESCE(intune_last_sync_at,''),
		       COALESCE(ownership,''), COALESCE(device_category,''), COALESCE(manufacturer,''), COALESCE(boot_mode,'')
		FROM devices
		ORDER BY hostname ASC`)
	if err != nil {
		return nil, SidebarCounts{}, err
	}
	defer func() { _ = rows.Close() }()

	type hostRef struct{ id, hostname string }
	hostByName := make(map[string]hostRef)
	var list []DeviceSummary
	now := time.Now().UTC()

	for rows.Next() {
		var d DeviceSummary
		var retiredInt, virtInt int
		if err := rows.Scan(
			&d.ID, &d.Platform, &d.Hostname, &d.FQDN, &d.Domain, &d.RoleDetected, &d.RoleOverride,
			&d.PrimaryUser, &d.CurrentUser, &d.Room, &d.OSName, &d.OSVersion, &d.OSBuild,
			&d.RAMBytes, &d.DiskTotal, &d.DiskFree, &d.PrimaryIP, &d.PrimaryMAC,
			&d.Model, &d.Serial, &d.SecureBoot, &d.LatestKB, &d.LatestKBDate,
			&d.TimeOffsetMS, &d.TimeSyncOK, &retiredInt, &d.LastSeenAt, &virtInt, &d.HypervisorHost, &d.HypervisorKind,
			&d.IntuneComplianceState, &d.IntuneEncrypted, &d.IntuneLastSyncAt,
			&d.Ownership, &d.DeviceCategory, &d.Manufacturer, &d.BootMode,
		); err != nil {
			return nil, counts, err
		}
		if f := strings.ToLower(strings.TrimSpace(d.FQDN)); f != "" {
			if _, exists := hostByName[f]; !exists {
				hostByName[f] = hostRef{id: d.ID, hostname: d.Hostname}
			}
		}
		if hn := strings.ToLower(strings.TrimSpace(d.Hostname)); hn != "" {
			if _, exists := hostByName[hn]; !exists {
				hostByName[hn] = hostRef{id: d.ID, hostname: d.Hostname}
			}
		}
		d.Retired = retiredInt == 1
		d.IsVirtual = virtInt == 1
		d.Role = d.RoleDetected
		if d.RoleOverride != "" {
			d.Role = d.RoleOverride
		}
		d.Building = matchBuilding(d.PrimaryIP, subnets)
		d.Status = computeStatus(d.LastSeenAt, d.Retired, now)
		d.IsEOL = matchesEOLRules(d.Platform, d.OSName, d.OSBuild, eolRules)
		if d.Retired {
			if t, err := time.Parse(time.RFC3339, d.LastSeenAt); err == nil && now.Sub(t) <= 7*24*time.Hour {
				d.RetiredReporting = true
			}
		}

		counts.Total++
		if matchCollection(d, "att:any") {
			counts.Attention++
		}
		switch d.Status {
		case "active":
			counts.Active++
		case "stale":
			counts.Stale++
		case "missing":
			counts.Missing++
		case "retired":
			counts.Retired++
		}
		if d.RetiredReporting {
			counts.RetiredReporting++
		}
		if !d.Retired {
			switch d.Role {
			case "desktop":
				counts.Desktops++
			case "server":
				counts.Servers++
			case "appliance":
				counts.Appliances++
			case "lab":
				counts.Labs++
			}
			if d.IsEOL {
				counts.EOL++
			}
			if d.SecureBoot.Valid && d.SecureBoot.Int64 == 0 {
				counts.NoSB++
			}
			if isStaleKBFor(d.Platform, d.LatestKBDate) {
				counts.StaleKB++
			}
			if isLowDisk(d.DiskTotal, d.DiskFree) {
				counts.LowDisk++
			}
			if isClockDrift(d.TimeSyncOK, d.TimeOffsetMS) {
				counts.ClockDrift++
			}
		}
		if d.Building != "" && !d.Retired {
			counts.Buildings[d.Building]++
		}
		if d.Platform != "" && !d.Retired {
			counts.Platforms[d.Platform]++
		}
		list = append(list, d)
	}
	for i := range list {
		if !list[i].IsVirtual || list[i].HypervisorHost == "" {
			continue
		}
		hvLower := strings.ToLower(strings.TrimSpace(list[i].HypervisorHost))
		ref, ok := hostByName[hvLower]
		if !ok {
			if dot := strings.IndexByte(hvLower, '.'); dot > 0 {
				ref, ok = hostByName[hvLower[:dot]]
			}
		}
		if ok && ref.id != list[i].ID {
			list[i].HypervisorHostID = ref.id
			list[i].HypervisorName = ref.hostname
		}
	}
	rowsErr := rows.Err()
	_ = rows.Close()
	if rowsErr != nil {
		return list, counts, rowsErr
	}
	// Resolve live switch port / AP locations using each device's primary MAC (best effort).
	if len(list) > 0 {
		macs := make([]string, 0, len(list))
		for _, d := range list {
			if d.PrimaryMAC != "" {
				macs = append(macs, d.PrimaryMAC)
			}
		}
		if len(macs) > 0 {
			locs, err := s.netStore.ResolveMACLocations(r.Context(), macs)
			arpIPs, arpErr := s.netStore.LookupARPIPs(r.Context(), macs)
			for i := range list {
				if err == nil {
					if loc, ok := locs[list[i].PrimaryMAC]; ok {
						l := loc
						list[i].NetLoc = &l
					}
				}
				if list[i].PrimaryIP == "" {
					if list[i].NetLoc != nil && list[i].NetLoc.IP != "" {
						list[i].PrimaryIP = list[i].NetLoc.IP
					} else if arpErr == nil && list[i].PrimaryMAC != "" {
						if ip, ok := arpIPs[list[i].PrimaryMAC]; ok && ip != "" {
							list[i].PrimaryIP = ip
						}
					}
					if list[i].PrimaryIP != "" && list[i].Building == "" {
						list[i].Building = matchBuilding(list[i].PrimaryIP, subnets)
					}
				}
			}
		}
	}
	return list, counts, nil
}

func computeStatus(lastSeen string, retired bool, now time.Time) string {
	if retired {
		return "retired"
	}
	t, err := time.Parse(time.RFC3339, lastSeen)
	if err != nil {
		return "missing"
	}
	age := now.Sub(t)
	if age > 30*24*time.Hour {
		return "missing"
	}
	if age > 7*24*time.Hour {
		return "stale"
	}
	return "active"
}

// ---- Handlers ----

func osLabel(d DeviceSummary) string {
	label := strings.TrimSpace(strings.TrimPrefix(d.OSName, "Microsoft ") + " " + d.OSVersion)
	if label == "" {
		return "Unknown"
	}
	return label
}

func (s *Server) filterDevices(r *http.Request, all []DeviceSummary) []DeviceSummary {
	col := strings.TrimSpace(r.URL.Query().Get("col"))
	if col == "" {
		col = "all"
	}
	q := strings.TrimSpace(r.URL.Query().Get("q"))
	ql := strings.ToLower(q)
	swID := strings.TrimSpace(r.URL.Query().Get("sw_id"))
	swName := strings.TrimSpace(r.URL.Query().Get("sw_name"))
	swVer := strings.TrimSpace(r.URL.Query().Get("sw_ver"))
	sortKey := strings.TrimSpace(r.URL.Query().Get("sort"))
	if sortKey == "" {
		sortKey = "hostname"
	}
	sortDir := strings.TrimSpace(r.URL.Query().Get("dir"))
	if sortDir != "desc" {
		sortDir = "asc"
	}

	var swMatch map[string]bool
	if swID != "" {
		swMatch = make(map[string]bool)
		rows, err := s.db.QueryContext(r.Context(), `
			SELECT DISTINCT ds.device_id
			FROM device_software ds
			WHERE ds.software_id = ?`, swID)
		if err == nil {
			for rows.Next() {
				var id string
				if rows.Scan(&id) == nil {
					swMatch[id] = true
				}
			}
			_ = rows.Close()
		}
	} else if swName != "" {
		swMatch = make(map[string]bool)
		rows, err := s.db.QueryContext(r.Context(), `
			SELECT DISTINCT ds.device_id
			FROM device_software ds
			JOIN software_catalog c ON c.id = ds.software_id
			WHERE c.name = ? AND (? = '' OR c.version = ?)`, swName, swVer, swVer)
		if err == nil {
			for rows.Next() {
				var id string
				if rows.Scan(&id) == nil {
					swMatch[id] = true
				}
			}
			_ = rows.Close()
		}
	}

	params := r.URL.Query()
	status, role, issue, building, plat := params.Get("status"), params.Get("role"), params.Get("issue"), params.Get("building"), strings.ToLower(params.Get("platform"))
	tokGroups := parseFilterTokens(params["f"])
	var out []DeviceSummary
	for _, d := range all {
		if (status != "" && status != d.Status) || (role != "" && role != d.Role) || (building != "" && building != d.Building) || (plat != "" && plat != d.Platform) || (issue != "" && !matchCollection(d, "att:"+issue)) {
			continue
		}
		if len(tokGroups) > 0 && !matchFilterTokenGroups(d, tokGroups) {
			continue
		}

		if !matchCollection(d, col) {
			continue
		}
		if swMatch != nil && !swMatch[d.ID] {
			continue
		}
		if ql != "" {
			locExtra := ""
			if d.IsVirtual {
				locExtra = "virtual " + d.HypervisorHost + " " + d.HypervisorName
			}
			hay := strings.ToLower(strings.Join([]string{
				d.Hostname, d.Domain, d.Role, d.PrimaryUser, d.CurrentUser,
				d.Building, d.Room, locExtra, d.OSName, d.OSVersion, d.OSBuild, d.PrimaryIP, d.PrimaryMAC, d.Serial, d.Model,
			}, " "))
			if !strings.Contains(hay, ql) {
				continue
			}
		}
		out = append(out, d)
	}

	mult := 1
	if sortDir == "desc" {
		mult = -1
	}
	sort.SliceStable(out, func(i, j int) bool {
		a, b := out[i], out[j]
		switch sortKey {
		case "status":
			return mult*strings.Compare(a.Status, b.Status) < 0
		case "role":
			return mult*strings.Compare(a.Role, b.Role) < 0
		case "user":
			return mult*strings.Compare(strings.ToLower(a.PrimaryUser), strings.ToLower(b.PrimaryUser)) < 0
		case "location":
			locKey := func(d DeviceSummary) string {
				if d.IsVirtual {
					h := d.HypervisorName
					if h == "" {
						h = d.HypervisorHost
					}
					return "virtual " + strings.ToLower(h)
				}
				return strings.ToLower(d.Building + d.Room)
			}
			return mult*strings.Compare(locKey(a), locKey(b)) < 0
		case "os":
			return mult*strings.Compare(a.OSName+a.OSVersion, b.OSName+b.OSVersion) < 0
		case "ram":
			return mult*cmpInt64(a.RAMBytes, b.RAMBytes) < 0
		case "disk":
			return mult*cmpInt64(int64(diskPct(a.DiskTotal, a.DiskFree)), int64(diskPct(b.DiskTotal, b.DiskFree))) < 0
		case "ip":
			return mult*cmpIP(a.PrimaryIP, b.PrimaryIP) < 0
		case "seen":
			return mult*strings.Compare(a.LastSeenAt, b.LastSeenAt) < 0
		default:
			return mult*strings.Compare(strings.ToLower(a.Hostname), strings.ToLower(b.Hostname)) < 0
		}
	})
	return out
}

func parseFilterTokens(raw []string) map[string][]string {
	if len(raw) == 0 {
		return nil
	}
	groups := make(map[string][]string)
	for _, item := range raw {
		k, v, ok := strings.Cut(item, ":")
		if !ok {
			continue
		}
		k = strings.ToLower(strings.TrimSpace(k))
		v = strings.ToLower(strings.TrimSpace(v))
		if k == "" || v == "" {
			continue
		}
		groups[k] = append(groups[k], v)
	}
	return groups
}

func matchFilterTokenGroups(d DeviceSummary, groups map[string][]string) bool {
	for k, vals := range groups {
		ok := false
		for _, v := range vals {
			if matchFilterToken(d, k, v) {
				ok = true
				break
			}
		}
		if !ok {
			return false
		}
	}
	return true
}

func matchFilterToken(d DeviceSummary, key, v string) bool {
	switch key {
	case "intune":
		switch v {
		case "enrolled", "yes":
			return d.IntuneLastSyncAt != ""
		case "not_enrolled", "no":
			return d.IntuneLastSyncAt == ""
		case "compliant":
			return strings.EqualFold(d.IntuneComplianceState, "compliant")
		case "noncompliant":
			return strings.EqualFold(d.IntuneComplianceState, "noncompliant")
		default:
			return strings.Contains(strings.ToLower(d.IntuneComplianceState), v)
		}
	case "encrypted":
		switch v {
		case "yes", "true":
			return d.IntuneEncrypted.Valid && d.IntuneEncrypted.Int64 == 1
		case "no", "false":
			return d.IntuneEncrypted.Valid && d.IntuneEncrypted.Int64 == 0
		default:
			return !d.IntuneEncrypted.Valid
		}
	case "os":
		lbl := strings.ToLower(osLabel(d))
		return lbl == v || strings.Contains(lbl, v)
	case "status":
		return d.Status == v
	case "role":
		return d.Role == v
	case "platform":
		return strings.EqualFold(d.Platform, v)
	case "building":
		b := strings.ToLower(d.Building)
		return b == v || strings.Contains(b, v)
	case "flag":
		return matchCollection(d, "att:"+v)
	case "type":
		if v == "virtual" || v == "vm" || v == "yes" {
			return d.IsVirtual
		}
		return !d.IsVirtual
	case "disk":
		var thresh int
		_, err := fmt.Sscanf(strings.Trim(v, "<% "), "%d", &thresh)
		if err != nil || d.DiskTotal <= 0 {
			return false
		}
		return diskPct(d.DiskTotal, d.DiskFree) < thresh
	case "ram":
		gb := float64(d.RAMBytes) / float64(1<<30)
		switch v {
		case "le8":
			return gb > 0 && gb <= 8.5
		case "ge16":
			return gb >= 15.5
		case "ge32":
			return gb >= 31.5
		default:
			return true
		}
	case "mfg":
		return strings.Contains(strings.ToLower(d.Manufacturer), v)
	default:
		return true
	}
}

func matchCollection(d DeviceSummary, col string) bool {
	switch {
	case col == "all":
		return true
	case col == "active":
		return d.Status == "active"
	case col == "stale":
		return d.Status == "stale"
	case col == "missing":
		return d.Status == "missing"
	case col == "overdue":
		return d.Status == "stale" || d.Status == "missing"
	case col == "retired":
		return d.Retired
	case col == "role:desktop":
		return !d.Retired && d.Role == "desktop"
	case col == "role:server":
		return !d.Retired && d.Role == "server"
	case col == "role:appliance":
		return !d.Retired && d.Role == "appliance"
	case col == "role:lab":
		return !d.Retired && d.Role == "lab"
	case col == "att:any":
		return d.RetiredReporting || (!d.Retired && (d.IsEOL || (d.SecureBoot.Valid && d.SecureBoot.Int64 == 0) || isStaleKBFor(d.Platform, d.LatestKBDate) || isLowDisk(d.DiskTotal, d.DiskFree) || isClockDrift(d.TimeSyncOK, d.TimeOffsetMS)))
	case col == "att:eol":
		return !d.Retired && d.IsEOL
	case col == "att:sb":
		return !d.Retired && d.SecureBoot.Valid && d.SecureBoot.Int64 == 0
	case col == "att:kb":
		return !d.Retired && isStaleKBFor(d.Platform, d.LatestKBDate)
	case col == "att:disk":
		return !d.Retired && isLowDisk(d.DiskTotal, d.DiskFree)
	case col == "att:clock":
		return !d.Retired && isClockDrift(d.TimeSyncOK, d.TimeOffsetMS)
	case col == "att:retired_reporting":
		return d.RetiredReporting
	case strings.HasPrefix(col, "os:"):
		return osLabel(d) == strings.TrimPrefix(col, "os:")
	case strings.HasPrefix(col, "plat:"):
		return !d.Retired && strings.EqualFold(d.Platform, strings.TrimPrefix(col, "plat:"))
	case strings.HasPrefix(col, "bldg:"):
		return !d.Retired && strings.EqualFold(d.Building, strings.TrimPrefix(col, "bldg:"))
	default:
		return true
	}
}

func (s *Server) handleDevicesCSV(w http.ResponseWriter, r *http.Request) {
	subnets, err := s.loadSubnets(r)
	if err != nil {
		http.Error(w, "Database error", http.StatusInternalServerError)
		return
	}
	all, _, err := s.loadAllDevices(r, subnets)
	if err != nil {
		http.Error(w, "Database error", http.StatusInternalServerError)
		return
	}
	filtered := s.filterDevices(r, all)

	w.Header().Set("Content-Type", "text/csv; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="netgather-devices.csv"`)
	cw := csv.NewWriter(w)
	_ = cw.Write([]string{"Hostname", "Status", "Role", "Primary User", "Building", "Room", "OS", "Version", "Build", "RAM", "Disk Free", "IP", "MAC", "Serial", "Last Seen"})
	for _, d := range filtered {
		row := []string{
			d.Hostname, d.Status, d.Role, d.PrimaryUser, d.Building, d.Room,
			d.OSName, d.OSVersion, d.OSBuild, fmtBytes(d.RAMBytes), fmtBytes(d.DiskFree),
			d.PrimaryIP, d.PrimaryMAC, d.Serial, d.LastSeenAt,
		}
		for i := range row {
			row[i] = sanitizeCSVCell(row[i])
		}
		_ = cw.Write(row)
	}
	cw.Flush()
}

func sanitizeCSVCell(s string) string {
	trimmed := strings.TrimLeft(s, " \t\r\n")
	if trimmed != "" && strings.ContainsRune("=+-@", rune(trimmed[0])) {
		return "'" + s
	}
	if s != "" && (s[0] == '\t' || s[0] == '\r' || s[0] == '\n') {
		return "'" + s
	}
	return s
}

var kbIDPattern = regexp.MustCompile(`(?i)^KB[0-9]+$`)

func parseID(raw string) (int64, error) {
	var id int64
	_, err := fmt.Sscanf(strings.TrimSpace(raw), "%d", &id)
	if err != nil || id <= 0 {
		return 0, errors.New("invalid id")
	}
	return id, nil
}

// ---- Device helpers ----

func fmtBytes(b int64) string {
	if b <= 0 {
		return "—"
	}
	const gi = int64(1 << 30)
	const ti = int64(1 << 40)
	if b >= ti {
		return fmt.Sprintf("%.1f TB", float64(b)/float64(ti))
	}
	return fmt.Sprintf("%d GB", b/gi)
}

func diskPct(total, free int64) int {
	if total <= 0 {
		return 0
	}
	return int((free * 100) / total)
}

func stripCIDR(s string) string {
	if p, err := netip.ParsePrefix(strings.TrimSpace(s)); err == nil {
		return p.Addr().String()
	}
	return s
}

func shortUser(u string) string {
	if u == "" {
		return "—"
	}
	if i := strings.LastIndex(u, `\`); i >= 0 {
		return u[i+1:]
	}
	return u
}

func isStaleKBFor(platform, date string) bool {
	p := strings.ToLower(strings.TrimSpace(platform))
	if p != "" && p != "windows" && strings.TrimSpace(date) == "" {
		return false
	}
	return isStaleKB(date)
}

func platformLabel(p string) string {
	switch strings.ToLower(strings.TrimSpace(p)) {
	case "windows":
		return "Windows"
	case "linux":
		return "Linux"
	case "macos":
		return "macOS"
	case "", "all":
		return "All"
	default:
		return p
	}
}

func isStaleKB(date string) bool {
	if strings.TrimSpace(date) == "" {
		return true
	}
	t, err := time.Parse("2006-01-02", strings.TrimSpace(date))
	if err != nil {
		// Malformed KB dates are treated as needing attention rather than fresh.
		return true
	}
	return time.Since(t) > 90*24*time.Hour
}

func isLowDisk(total, free int64) bool {
	return total > 0 && diskPct(total, free) < 15
}

// isClockDrift flags unsynchronized clocks or offsets exceeding ±1 minute (60,000 ms).
func isClockDrift(syncOK sql.NullInt64, offset sql.NullFloat64) bool {
	if syncOK.Valid && syncOK.Int64 == 0 {
		return true
	}
	return offset.Valid && (offset.Float64 > 60000 || offset.Float64 < -60000)
}

func cmpIP(a, b string) int {
	pa, errA := netip.ParseAddr(stripCIDR(a))
	pb, errB := netip.ParseAddr(stripCIDR(b))
	switch {
	case errA == nil && errB == nil:
		return pa.Unmap().Compare(pb.Unmap())
	case errA == nil:
		return -1
	case errB == nil:
		return 1
	default:
		return strings.Compare(a, b)
	}
}

func cmpInt64(a, b int64) int {
	switch {
	case a < b:
		return -1
	case a > b:
		return 1
	default:
		return 0
	}
}
