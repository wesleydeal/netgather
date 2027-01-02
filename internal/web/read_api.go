package web

import (
	"crypto/subtle"
	"encoding/json"
	"net"
	"net/http"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/wesleydeal/netgather/internal/auth"
)

type apiDevice struct {
	ID               string `json:"id"`
	Hostname         string `json:"hostname"`
	Role             string `json:"role"`
	Building         string `json:"building,omitempty"`
	Room             string `json:"room,omitempty"`
	Model            string `json:"model,omitempty"`
	Serial           string `json:"serial,omitempty"`
	PrimaryIP        string `json:"primary_ip,omitempty"`
	OS               string `json:"os,omitempty"`
	Status           string `json:"status"`
	LastSeenAt       string `json:"last_seen_at"`
	PrimaryUser      string `json:"primary_user,omitempty"`
	CurrentUser      string `json:"current_user,omitempty"`
	IsCurrent        bool   `json:"is_current,omitempty"`
	IsPrimary        bool   `json:"is_primary,omitempty"`
	IsShared         bool   `json:"is_shared,omitempty"`
	ProfileCount     int    `json:"profile_count"`
	LastUseAt        string `json:"last_use_at,omitempty"`
	RecentLogonCount int    `json:"recent_logon_count,omitempty"`
	LowDisk          bool   `json:"low_disk,omitempty"`
	IsEOL            bool   `json:"is_eol,omitempty"`
	NetLocation      string `json:"net_location,omitempty"`
}

func (s *Server) verifyReadAPI(w http.ResponseWriter, r *http.Request) bool {
	if s.cfg.ReadAPIToken == "" {
		http.NotFound(w, r)
		return false
	}
	// Read API is internal-only (container-to-container); reject proxied external traffic.
	if len(r.Header.Values("X-Forwarded-For")) > 0 {
		http.Error(w, "Forbidden", http.StatusForbidden)
		return false
	}
	if !s.cfg.DevMode {
		host, _, err := net.SplitHostPort(r.RemoteAddr)
		if err != nil {
			host = r.RemoteAddr
		}
		ip, err := netip.ParseAddr(strings.TrimSpace(host))
		if err != nil || !auth.IsRFC1918(ip.Unmap(), true) {
			http.Error(w, "Forbidden", http.StatusForbidden)
			return false
		}
	}
	tok := extractBearer(r.Header.Get("Authorization"))
	if tok == "" || subtle.ConstantTimeCompare([]byte(tok), []byte(s.cfg.ReadAPIToken)) != 1 {
		http.Error(w, "Unauthorized", http.StatusUnauthorized)
		return false
	}
	return true
}

func apiShortUser(s string) string {
	if strings.TrimSpace(s) == "" {
		return ""
	}
	return shortUser(s)
}

func apiOSLabel(osName, osVer string) string {
	if strings.TrimSpace(osName) == "" && strings.TrimSpace(osVer) == "" {
		return ""
	}
	return osLabel(DeviceSummary{OSName: osName, OSVersion: osVer})
}

func normalizeLookupUsername(raw string) string {
	u := strings.ToLower(strings.TrimSpace(raw))
	if u == "" {
		return ""
	}
	if at := strings.IndexByte(u, '@'); at >= 0 {
		u = u[:at]
	}
	if slash := strings.LastIndexByte(u, '\\'); slash >= 0 {
		u = u[slash+1:]
	}
	return strings.TrimSpace(u)
}

func parseAPILimit(raw string, def, maxVal int) int {
	n, err := strconv.Atoi(strings.TrimSpace(raw))
	if err != nil || n <= 0 {
		return def
	}
	if n > maxVal {
		return maxVal
	}
	return n
}

func isIncludedRole(role string, includeServers bool) bool {
	if includeServers {
		return true
	}
	return role != "server" && role != "appliance"
}

func (s *Server) loadProfileCounts(r *http.Request) map[string]int {
	out := make(map[string]int)
	rows, err := s.db.QueryContext(r.Context(), `
		SELECT device_id, COUNT(DISTINCT lower(username))
		FROM device_profiles
		WHERE is_ignored = 0
		GROUP BY device_id`)
	if err != nil {
		return out
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var id string
		var n int
		if rows.Scan(&id, &n) == nil {
			out[id] = n
		}
	}
	return out
}

func (s *Server) handleAPIUserDevices(w http.ResponseWriter, r *http.Request) {
	if !s.verifyReadAPI(w, r) {
		return
	}
	user := normalizeLookupUsername(r.URL.Query().Get("username"))
	if user == "" {
		http.Error(w, "Bad Request: username is required", http.StatusBadRequest)
		return
	}
	limit := parseAPILimit(r.URL.Query().Get("limit"), 5, 20)
	includeServers := r.URL.Query().Get("include_servers") == "1" || strings.EqualFold(r.URL.Query().Get("include_servers"), "true")

	subnets, err := s.loadSubnets(r)
	if err != nil {
		http.Error(w, "Internal Server Error", http.StatusInternalServerError)
		return
	}
	eolRules, err := s.loadEOLRules(r)
	if err != nil {
		http.Error(w, "Internal Server Error", http.StatusInternalServerError)
		return
	}
	profileCounts := s.loadProfileCounts(r)

	type profileHit struct {
		lastUse string
		logons  int
	}
	profHits := make(map[string]profileHit)
	pRows, err := s.db.QueryContext(r.Context(), `
		SELECT device_id, COALESCE(last_use_at, ''), recent_logon_count
		FROM device_profiles
		WHERE is_ignored = 0
		  AND lower(CASE WHEN instr(username, '\') > 0 THEN substr(username, instr(username, '\') + 1) ELSE username END) = ?`, user)
	if err != nil {
		http.Error(w, "Internal Server Error", http.StatusInternalServerError)
		return
	}
	for pRows.Next() {
		var devID, lastUse string
		var logons int
		if pRows.Scan(&devID, &lastUse, &logons) == nil {
			prev, ok := profHits[devID]
			if !ok || lastUse > prev.lastUse || (lastUse == prev.lastUse && logons > prev.logons) {
				profHits[devID] = profileHit{lastUse: lastUse, logons: logons}
			}
		}
	}
	_ = pRows.Close()

	rows, err := s.db.QueryContext(r.Context(), `
		SELECT id, hostname, platform, COALESCE(role_override, role_detected), room,
		       COALESCE(model, ''), COALESCE(serial, ''), COALESCE(primary_ip, ''), COALESCE(primary_mac, ''),
		       COALESCE(os_name, ''), COALESCE(os_version, ''), COALESCE(os_build, ''),
		       disk_total_bytes, disk_free_bytes, last_seen_at,
		       COALESCE(primary_user_override, primary_user_computed, ''), COALESCE(current_user, '')
		FROM devices
		WHERE retired = 0 AND lower(platform) = 'windows'`)
	if err != nil {
		http.Error(w, "Internal Server Error", http.StatusInternalServerError)
		return
	}
	defer func() { _ = rows.Close() }()

	now := time.Now().UTC()
	var items []apiDevice
	var macByIdx []string

	for rows.Next() {
		var id, hostname, platform, role, room, model, serial, ip, mac, osName, osVer, osBuild, lastSeen, primUser, curUser string
		var diskTotal, diskFree int64
		if err := rows.Scan(&id, &hostname, &platform, &role, &room, &model, &serial, &ip, &mac, &osName, &osVer, &osBuild, &diskTotal, &diskFree, &lastSeen, &primUser, &curUser); err != nil {
			http.Error(w, "Internal Server Error", http.StatusInternalServerError)
			return
		}
		if !isIncludedRole(role, includeServers) {
			continue
		}
		isCurrent := normalizeLookupUsername(curUser) == user
		isPrimary := normalizeLookupUsername(primUser) == user
		hit, hasProfile := profHits[id]
		if !hasProfile && !isCurrent && !isPrimary {
			continue
		}
		pCount := profileCounts[id]
		items = append(items, apiDevice{
			ID:               id,
			Hostname:         hostname,
			Role:             role,
			Building:         matchBuilding(ip, subnets),
			Room:             room,
			Model:            model,
			Serial:           serial,
			PrimaryIP:        stripCIDR(ip),
			OS:               apiOSLabel(osName, osVer),
			Status:           computeStatus(lastSeen, false, now),
			LastSeenAt:       lastSeen,
			PrimaryUser:      apiShortUser(primUser),
			CurrentUser:      apiShortUser(curUser),
			IsCurrent:        isCurrent,
			IsPrimary:        isPrimary,
			IsShared:         pCount >= 3 || role == "lab",
			ProfileCount:     pCount,
			LastUseAt:        hit.lastUse,
			RecentLogonCount: hit.logons,
			LowDisk:          isLowDisk(diskTotal, diskFree),
			IsEOL:            matchesEOLRules(platform, osName, osBuild, eolRules),
		})
		macByIdx = append(macByIdx, mac)
	}
	if err := rows.Err(); err != nil {
		http.Error(w, "Internal Server Error", http.StatusInternalServerError)
		return
	}

	// Keep MAC paired with each item while sorting.
	type ranked struct {
		dev apiDevice
		mac string
	}
	paired := make([]ranked, len(items))
	for i := range items {
		paired[i] = ranked{dev: items[i], mac: macByIdx[i]}
	}
	sort.SliceStable(paired, func(i, j int) bool {
		a, b := paired[i].dev, paired[j].dev
		if a.IsCurrent != b.IsCurrent {
			return a.IsCurrent
		}
		if a.IsPrimary != b.IsPrimary {
			return a.IsPrimary
		}
		if a.RecentLogonCount != b.RecentLogonCount {
			return a.RecentLogonCount > b.RecentLogonCount
		}
		if a.LastUseAt != b.LastUseAt {
			return a.LastUseAt > b.LastUseAt
		}
		if a.LastSeenAt != b.LastSeenAt {
			return a.LastSeenAt > b.LastSeenAt
		}
		return a.Hostname < b.Hostname
	})
	if len(paired) > limit {
		paired = paired[:limit]
	}

	out := make([]apiDevice, len(paired))
	macs := make([]string, 0, len(paired))
	for i, p := range paired {
		out[i] = p.dev
		if p.mac != "" {
			macs = append(macs, p.mac)
		}
	}
	if len(macs) > 0 {
		if locs, err := s.netStore.ResolveMACLocations(r.Context(), macs); err == nil {
			for i, p := range paired {
				if loc, ok := locs[p.mac]; ok {
					out[i].NetLocation = loc.ShortLabel
				}
			}
		}
	}

	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"username": user,
		"devices":  out,
	})
}

func (s *Server) handleAPIDeviceLookup(w http.ResponseWriter, r *http.Request) {
	if !s.verifyReadAPI(w, r) {
		return
	}
	q := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("q")))
	if q == "" {
		http.Error(w, "Bad Request: q is required", http.StatusBadRequest)
		return
	}
	limit := parseAPILimit(r.URL.Query().Get("limit"), 5, 20)
	includeServers := r.URL.Query().Get("include_servers") == "1" || strings.EqualFold(r.URL.Query().Get("include_servers"), "true")

	subnets, err := s.loadSubnets(r)
	if err != nil {
		http.Error(w, "Internal Server Error", http.StatusInternalServerError)
		return
	}
	eolRules, err := s.loadEOLRules(r)
	if err != nil {
		http.Error(w, "Internal Server Error", http.StatusInternalServerError)
		return
	}
	profileCounts := s.loadProfileCounts(r)

	rows, err := s.db.QueryContext(r.Context(), `
		SELECT id, hostname, platform, COALESCE(role_override, role_detected), room,
		       COALESCE(model, ''), COALESCE(serial, ''), COALESCE(primary_ip, ''), COALESCE(primary_mac, ''),
		       COALESCE(os_name, ''), COALESCE(os_version, ''), COALESCE(os_build, ''),
		       disk_total_bytes, disk_free_bytes, last_seen_at,
		       COALESCE(primary_user_override, primary_user_computed, ''), COALESCE(current_user, '')
		FROM devices
		WHERE retired = 0 AND lower(platform) = 'windows'
		  AND (
		    lower(hostname) LIKE '%' || ? || '%'
		    OR lower(room) LIKE '%' || ? || '%'
		    OR lower(COALESCE(primary_ip, '')) LIKE '%' || ? || '%'
		    OR lower(COALESCE(serial, '')) LIKE '%' || ? || '%'
		  )`, q, q, q, q)
	if err != nil {
		http.Error(w, "Internal Server Error", http.StatusInternalServerError)
		return
	}
	defer func() { _ = rows.Close() }()

	type ranked struct {
		dev   apiDevice
		mac   string
		exact bool
	}
	now := time.Now().UTC()
	var matched []ranked

	for rows.Next() {
		var id, hostname, platform, role, room, model, serial, ip, mac, osName, osVer, osBuild, lastSeen, primUser, curUser string
		var diskTotal, diskFree int64
		if err := rows.Scan(&id, &hostname, &platform, &role, &room, &model, &serial, &ip, &mac, &osName, &osVer, &osBuild, &diskTotal, &diskFree, &lastSeen, &primUser, &curUser); err != nil {
			http.Error(w, "Internal Server Error", http.StatusInternalServerError)
			return
		}
		if !isIncludedRole(role, includeServers) {
			continue
		}
		cleanIP := stripCIDR(ip)
		exact := strings.EqualFold(hostname, q) || strings.EqualFold(room, q) || strings.EqualFold(cleanIP, q) || strings.EqualFold(serial, q)
		pCount := profileCounts[id]
		matched = append(matched, ranked{
			dev: apiDevice{
				ID:           id,
				Hostname:     hostname,
				Role:         role,
				Building:     matchBuilding(ip, subnets),
				Room:         room,
				Model:        model,
				Serial:       serial,
				PrimaryIP:    cleanIP,
				OS:           apiOSLabel(osName, osVer),
				Status:       computeStatus(lastSeen, false, now),
				LastSeenAt:   lastSeen,
				PrimaryUser:  apiShortUser(primUser),
				CurrentUser:  apiShortUser(curUser),
				IsShared:     pCount >= 3 || role == "lab",
				ProfileCount: pCount,
				LowDisk:      isLowDisk(diskTotal, diskFree),
				IsEOL:        matchesEOLRules(platform, osName, osBuild, eolRules),
			},
			mac:   mac,
			exact: exact,
		})
	}
	if err := rows.Err(); err != nil {
		http.Error(w, "Internal Server Error", http.StatusInternalServerError)
		return
	}

	sort.SliceStable(matched, func(i, j int) bool {
		if matched[i].exact != matched[j].exact {
			return matched[i].exact
		}
		if matched[i].dev.LastSeenAt != matched[j].dev.LastSeenAt {
			return matched[i].dev.LastSeenAt > matched[j].dev.LastSeenAt
		}
		return matched[i].dev.Hostname < matched[j].dev.Hostname
	})
	if len(matched) > limit {
		matched = matched[:limit]
	}

	out := make([]apiDevice, len(matched))
	macs := make([]string, 0, len(matched))
	for i, m := range matched {
		out[i] = m.dev
		if m.mac != "" {
			macs = append(macs, m.mac)
		}
	}
	if len(macs) > 0 {
		if locs, err := s.netStore.ResolveMACLocations(r.Context(), macs); err == nil {
			for i, m := range matched {
				if loc, ok := locs[m.mac]; ok {
					out[i].NetLocation = loc.ShortLabel
				}
			}
		}
	}

	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"query":   q,
		"devices": out,
	})
}
