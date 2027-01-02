package network

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/wesleydeal/netgather/internal/config"
	"github.com/wesleydeal/netgather/internal/db"
	"github.com/gosnmp/gosnmp"
)

func TestOIDAndPortParsing(t *testing.T) {
	vlan, mac, ok := ParseDot1qFDBOID("1.3.6.1.2.1.17.7.1.2.2.1.2.40.0.21.93.51.13.4", oidDot1qTpFdbPort)
	if !ok || vlan != 40 || mac != "00:15:5d:33:0d:04" {
		t.Fatalf("ParseDot1qFDBOID got vlan=%d mac=%q ok=%v", vlan, mac, ok)
	}
	if vid, ok := ParseDot1qVlanFdbID("1.3.6.1.2.1.17.7.1.4.2.1.3.0.139", oidDot1qVlanFdbID); !ok || vid != 139 {
		t.Fatalf("ParseDot1qVlanFdbID got vid=%d ok=%v", vid, ok)
	}
	mac, ok = ParseDot1dFDBOID(".1.3.6.1.2.1.17.4.3.1.2.112.16.111.11.131.0", oidDot1dTpFdbPort)
	if !ok || mac != "70:10:6f:0b:83:00" {
		t.Fatalf("ParseDot1dFDBOID got mac=%q ok=%v", mac, ok)
	}
	lp, ok := ParseLLDPRemLocalPort("1.0.8802.1.1.2.1.4.1.1.9.12345.14.1", oidLLDPRemSysName)
	if !ok || lp != 14 {
		t.Fatalf("ParseLLDPRemLocalPort got lp=%d ok=%v", lp, ok)
	}
	if g, n := ParsePortGroup("A12"); g != "A" || n != 12 {
		t.Fatalf("ParsePortGroup(A12) = %q, %d", g, n)
	}
	if g, n := ParsePortGroup("1/1/48"); g != "1/1" || n != 48 {
		t.Fatalf("ParsePortGroup(1/1/48) = %q, %d", g, n)
	}
	model, fw := parseSysDescrMeta("HP J9851A Switch 5412Rzl2, revision KB.16.11.0030, ROM KB.16.01.0006")
	if model != "J9851A" || fw != "KB.16.11.0030" {
		t.Fatalf("parseSysDescrMeta got model=%q fw=%q", model, fw)
	}
	model, fw = parseSysDescrMeta("HP 2920 Switch Stack, revision WB.16.10.0026, ROM WB.16.03")
	if model != "2920 Stack" || fw != "WB.16.10.0026" {
		t.Fatalf("parseSysDescrMeta(stack) got model=%q fw=%q", model, fw)
	}
	if got := sanitizeSNMPText([]byte("TeleCenter Universe\x00")); got != "TeleCenter Universe" {
		t.Fatalf("sanitizeSNMPText(NUL) = %q", got)
	}
	if got := formatLLDPPortID(3, gosnmp.SnmpPDU{Value: []byte{0x08, 0x00, 0x0f, 0xab, 0xcd, 0xef}}); got != "08:00:0f:ab:cd:ef" {
		t.Fatalf("formatLLDPPortID(mac) = %q", got)
	}
	if got := formatLLDPPortID(4, gosnmp.SnmpPDU{Value: []byte{1, 10, 4, 50, 2}}); got != "10.4.50.2" {
		t.Fatalf("formatLLDPPortID(ipv4) = %q", got)
	}
	if got := formatLLDPPortID(5, gosnmp.SnmpPDU{Value: []byte("355\x00")}); got != "355" {
		t.Fatalf("formatLLDPPortID(ifName) = %q", got)
	}
	if got := formatLLDPPortID(0, gosnmp.SnmpPDU{Value: []byte{0xec, 0x8c, 0x26, 0x80, 0x60, 0x01}}); got != "ec:8c:26:80:60:01" {
		t.Fatalf("formatLLDPPortID(heuristic mac) = %q", got)
	}
}

func TestStoreUplinkSuppressionAndCorrelation(t *testing.T) {
	ctx := context.Background()
	sqldb, err := db.Open(ctx, ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = sqldb.Close() }()
	store := NewStore(sqldb)

	coreID, err := store.AddDevice(ctx, Device{Name: "SW-CORE", Host: "10.4.50.1", Kind: KindSwitch})
	if err != nil {
		t.Fatal(err)
	}
	edgeID, err := store.AddDevice(ctx, Device{Name: "SW-EDGE", Host: "10.4.50.2", Kind: KindSwitch})
	if err != nil {
		t.Fatal(err)
	}
	szID, err := store.AddDevice(ctx, Device{Name: "SZ-100", Host: "10.4.50.10", Kind: KindSmartZone})
	if err != nil {
		t.Fatal(err)
	}

	now := time.Now().UTC().Format(time.RFC3339)
	const (
		desktopMAC = "aa:bb:cc:00:00:01"
		laptopMAC  = "aa:bb:cc:00:00:02"
		apMAC      = "aa:bb:cc:aa:00:01"
	)

	// Core switch sees everything on its uplink A1.
	if err := store.SaveSwitchResult(ctx, coreID, &SwitchPollResult{
		SysName: "SW-CORE",
		Model:   "J9851A",
		Ports: []Port{
			{IfIndex: 1, IfName: "A1", AdminUp: true, LinkUp: true, SpeedMbps: 10000, IsUplink: true, UplinkReason: "lldp:SW-EDGE", MACCount: 40},
		},
		Sightings: []MACSighting{
			{MAC: desktopMAC, PortName: "A1", IfIndex: 1, VLANID: 10, IsUplink: true, PortMACCount: 40, LastSeenAt: now},
			{MAC: laptopMAC, PortName: "A1", IfIndex: 1, VLANID: 20, IsUplink: true, PortMACCount: 40, LastSeenAt: now},
			{MAC: apMAC, PortName: "A1", IfIndex: 1, VLANID: 10, IsUplink: true, PortMACCount: 40, LastSeenAt: now},
		},
	}); err != nil {
		t.Fatal(err)
	}

	// Edge switch sees desktop on access port 1/12, AP on 1/24 (along with laptop behind AP).
	if err := store.SaveSwitchResult(ctx, edgeID, &SwitchPollResult{
		SysName: "SW-EDGE",
		Model:   "J9729A",
		Ports: []Port{
			{IfIndex: 12, IfName: "1/12", AdminUp: true, LinkUp: true, SpeedMbps: 1000, PVID: 10, MACCount: 1},
			{IfIndex: 24, IfName: "1/24", AdminUp: true, LinkUp: true, SpeedMbps: 1000, PVID: 10, MACCount: 2},
		},
		Sightings: []MACSighting{
			{MAC: desktopMAC, PortName: "1/12", IfIndex: 12, VLANID: 10, PortMACCount: 1, LastSeenAt: now},
			{MAC: laptopMAC, PortName: "1/24", IfIndex: 24, VLANID: 20, PortMACCount: 2, LastSeenAt: now},
			{MAC: apMAC, PortName: "1/24", IfIndex: 24, VLANID: 10, PortMACCount: 2, LastSeenAt: now},
		},
	}); err != nil {
		t.Fatal(err)
	}

	// SmartZone reports AP and laptop associated wirelessly.
	if err := store.SaveSmartZoneResult(ctx, szID, &SmartZonePollResult{
		Model:    "Ruckus SmartZone 100",
		Firmware: "6.1.2.0.100",
		APs:      []AP{{APMAC: apMAC, Name: "AP-HS-201", Model: "R650", Status: "Online", ClientCount: 1}},
		Sightings: []MACSighting{
			{MAC: laptopMAC, SourceKind: "wireless", PortName: "AP-HS-201", APMAC: apMAC, SSID: "Staff", Radio: "5GHz", RSSI: -58, LastSeenAt: now},
		},
	}); err != nil {
		t.Fatal(err)
	}

	// Edge port 1/24 should now be marked uplink because it hosts apMAC.
	ports, err := store.ListPorts(ctx, edgeID)
	if err != nil {
		t.Fatal(err)
	}
	foundAPUplink := false
	for _, p := range ports {
		if p.IfName == "1/24" && p.IsUplink && strings.Contains(p.UplinkReason, "AP-HS-201") {
			foundAPUplink = true
		}
	}
	if !foundAPUplink {
		t.Fatalf("expected port 1/24 to be marked uplink for AP-HS-201, got %+v", ports)
	}

	locs, err := store.ResolveMACLocations(ctx, []string{desktopMAC, laptopMAC, apMAC})
	if err != nil {
		t.Fatal(err)
	}
	if locs[desktopMAC].NetDeviceName != "SW-EDGE" || locs[desktopMAC].PortName != "1/12" {
		t.Fatalf("desktop resolved wrongly: %+v", locs[desktopMAC])
	}
	if locs[laptopMAC].SourceKind != "wireless" || locs[laptopMAC].PortName != "AP-HS-201" {
		t.Fatalf("laptop should resolve to wireless AP, got: %+v", locs[laptopMAC])
	}

	// Search by MAC without colons should work too.
	hits, err := store.SearchSightings(ctx, "aabbcc000001", 20)
	if err != nil || len(hits) == 0 {
		t.Fatalf("expected search hit for stripped MAC, got %d err=%v", len(hits), err)
	}
	if hits[0].NetDeviceName != "SW-EDGE" || hits[0].PortName != "1/12" {
		t.Fatalf("expected non-uplink access port first, got %+v", hits[0])
	}
}

func TestPollSmartZoneMock(t *testing.T) {
	var loggedOut atomic.Bool
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/serviceTicket"):
			_ = json.NewEncoder(w).Encode(map[string]string{
				"serviceTicket":     "tkt-123",
				"controllerVersion": "6.1.2.0.100",
			})
		case r.Method == http.MethodDelete && strings.HasSuffix(r.URL.Path, "/serviceTicket"):
			if r.URL.Query().Get("serviceTicket") == "tkt-123" {
				loggedOut.Store(true)
			}
			w.WriteHeader(http.StatusOK)
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/query/ap"):
			_ = json.NewEncoder(w).Encode(map[string]any{
				"totalCount": 1,
				"hasMore":    false,
				"list": []map[string]any{
					{"apMac": "AA-BB-CC-11-22-33", "deviceName": "AP-GYM-01", "model": "R650", "ip": "10.10.50.10", "zoneName": "Campus", "status": "Online"},
				},
			})
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/query/client"):
			_ = json.NewEncoder(w).Encode(map[string]any{
				"totalCount": 1,
				"hasMore":    false,
				"list": []map[string]any{
					{"clientMac": "11-22-33-44-55-66", "apMac": "AA-BB-CC-11-22-33", "ssid": "Staff", "radioType": "5G", "rssi": -61, "ipAddress": "10.4.130.55", "hostname": "LAP-01"},
				},
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	u, _ := url.Parse(srv.URL)
	port, _ := strconv.Atoi(u.Port())
	res, err := PollSmartZone(context.Background(), Device{
		Host: u.Hostname(),
		Port: port,
		Kind: KindSmartZone,
	}, config.SmartZoneProfile{
		User:               "ro-netgather",
		Pass:               "secret",
		APIVersion:         "v9_1",
		InsecureSkipVerify: true,
	}, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if !loggedOut.Load() {
		t.Fatal("expected PollSmartZone to DELETE /session on exit")
	}
	if res.Firmware != "6.1.2.0.100" || len(res.APs) != 1 || res.APs[0].APMAC != "aa:bb:cc:11:22:33" {
		t.Fatalf("unexpected AP result: %+v", res)
	}
	if len(res.Sightings) != 1 || res.Sightings[0].PortName != "AP-GYM-01" || res.Sightings[0].MAC != "11:22:33:44:55:66" {
		t.Fatalf("unexpected client result: %+v", res.Sightings)
	}
}

func TestBuildTopologyUplinkDownlinkAndAPs(t *testing.T) {
	ctx := context.Background()
	sqldb, err := db.Open(ctx, ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = sqldb.Close() }()
	store := NewStore(sqldb)

	coreID, err := store.AddDevice(ctx, Device{Name: "SW-CORE", Host: "10.4.50.1", Kind: KindSwitch})
	if err != nil {
		t.Fatal(err)
	}
	idfID, err := store.AddDevice(ctx, Device{Name: "SW-IDF", Host: "10.4.50.2", Kind: KindSwitch})
	if err != nil {
		t.Fatal(err)
	}
	szID, err := store.AddDevice(ctx, Device{Name: "SZ100", Host: "10.10.1.2", Kind: KindSmartZone})
	if err != nil {
		t.Fatal(err)
	}

	if err := store.SaveSwitchResult(ctx, coreID, &SwitchPollResult{
		SysName: "SW-CORE",
		Model:   "J9851A",
		Ports: []Port{
			{IfIndex: 1, IfName: "L1", AdminUp: true, LinkUp: true, SpeedMbps: 1000, LLDPSysName: "FW-CORE-01.example.local"},
			{IfIndex: 2, IfName: "K1", AdminUp: true, LinkUp: true, SpeedMbps: 10000, LLDPSysName: "SW-IDF", IsUplink: true},
			{IfIndex: 3, IfName: "K2", AdminUp: true, LinkUp: true, SpeedMbps: 10000, LLDPSysName: "SW-IDF", IsUplink: true},
		},
	}); err != nil {
		t.Fatal(err)
	}
	if err := store.SaveSwitchResult(ctx, idfID, &SwitchPollResult{
		SysName: "SW-IDF",
		Model:   "J9729A",
		Ports: []Port{
			{IfIndex: 1, IfName: "1/A1", AdminUp: true, LinkUp: true, SpeedMbps: 10000, LLDPSysName: "SW-CORE", IsUplink: true},
			{IfIndex: 2, IfName: "1/A2", AdminUp: true, LinkUp: true, SpeedMbps: 10000, LLDPSysName: "SW-CORE", IsUplink: true},
			{IfIndex: 3, IfName: "1/5", AdminUp: true, LinkUp: true, SpeedMbps: 1000, LLDPSysName: "2235 - BDF", IsUplink: true, UplinkReason: "mac-count:30"},
		},
	}); err != nil {
		t.Fatal(err)
	}
	if err := store.SaveSmartZoneResult(ctx, szID, &SmartZonePollResult{
		APs: []AP{{APMAC: "ec:8c:a2:25:9a:00", Name: "2235 - BDF", Model: "R710", Status: "Online", ClientCount: 12}},
	}); err != nil {
		t.Fatal(err)
	}

	topo, err := store.BuildTopology(ctx, true)
	if err != nil {
		t.Fatal(err)
	}
	if topo.RootKey != "fw:fw-core-01" {
		t.Fatalf("expected firewall root, got %q", topo.RootKey)
	}
	if r := topo.PortRoles[portRoleKey(coreID, 1)].Role; r != PortRoleFirewall {
		t.Fatalf("core L1 expected firewall, got %q", r)
	}
	if r := topo.PortRoles[portRoleKey(coreID, 2)].Role; r != PortRoleDownlink {
		t.Fatalf("core K1 expected downlink, got %q", r)
	}
	if r := topo.PortRoles[portRoleKey(idfID, 1)].Role; r != PortRoleUplink {
		t.Fatalf("idf 1/A1 expected uplink, got %q", r)
	}
	// LLDP sysName matching AP name should classify port 1/5 as AP even without MAC match.
	if r := topo.PortRoles[portRoleKey(idfID, 3)].Role; r != PortRoleAP {
		t.Fatalf("idf 1/5 expected ap, got %q", r)
	}
	// Verify aggregated 2x10G edge between core and idf.
	found2x := false
	foundAP := false
	for _, e := range topo.Edges {
		if e.Kind == "switch" && e.LinkCount == 2 && e.Label == "2×10G" {
			found2x = true
		}
		if e.Kind == "ap" && strings.HasPrefix(e.ToKey, "ap:") {
			foundAP = true
		}
	}
	if !found2x {
		t.Fatalf("expected aggregated 2×10G edge, got %+v", topo.Edges)
	}
	if !foundAP {
		t.Fatalf("expected AP leaf edge when includeAPs=true, got %+v", topo.Edges)
	}
}

func TestARPParsingAndCrossSwitchEnrichment(t *testing.T) {
	if ip, ok := ParseIPNetToMediaOID(".1.3.6.1.2.1.4.22.1.2.42.10.4.130.15", oidIPNetToMediaPhys); !ok || ip != "10.4.130.15" {
		t.Fatalf("ParseIPNetToMediaOID = (%q, %v), want (10.4.130.15, true)", ip, ok)
	}
	if ip, ok := ParseIPNetToPhysicalOID(".1.3.6.1.2.1.4.35.1.4.42.1.4.10.10.1.72", oidIPNetToPhysicalPhys); !ok || ip != "10.10.1.72" {
		t.Fatalf("ParseIPNetToPhysicalOID = (%q, %v), want (10.10.1.72, true)", ip, ok)
	}
	if _, ok := ParseIPNetToPhysicalOID(".1.3.6.1.2.1.4.35.1.4.42.2.16.254.128.0.0", oidIPNetToPhysicalPhys); ok {
		t.Fatal("expected IPv6 entry to be skipped by ParseIPNetToPhysicalOID")
	}
	for _, bad := range []string{"", "0.0.0.0", "127.0.0.1", "169.254.1.2", "224.0.0.1", "10.4.130.255"} {
		if isUsableARPIP(bad) {
			t.Fatalf("expected %q to be rejected by isUsableARPIP", bad)
		}
	}
	if !isUsableARPIP("10.4.130.42") {
		t.Fatal("expected 10.4.130.42 to be accepted by isUsableARPIP")
	}

	ctx := context.Background()
	sqldb, err := db.Open(ctx, filepath.Join(t.TempDir(), "arp.db"))
	if err != nil {
		t.Fatalf("open db: %v", err)
	}
	defer func() { _ = sqldb.Close() }()
	store := NewStore(sqldb)

	coreID, err := store.AddDevice(ctx, Device{Name: "SW-CORE", Host: "10.4.50.1", Kind: KindSwitch})
	if err != nil {
		t.Fatalf("add core: %v", err)
	}
	edgeID, err := store.AddDevice(ctx, Device{Name: "SW-EDGE", Host: "10.4.50.2", Kind: KindSwitch})
	if err != nil {
		t.Fatalf("add edge: %v", err)
	}

	// Core switch learns ARP mapping for MAC learned on edge switch port 5.
	if err := store.SaveSwitchResult(ctx, coreID, &SwitchPollResult{
		ARPEntries: []ARPEntry{{MAC: "aa:bb:cc:dd:ee:01", IP: "10.4.130.42"}},
	}); err != nil {
		t.Fatalf("save core: %v", err)
	}
	if err := store.SaveSwitchResult(ctx, edgeID, &SwitchPollResult{
		Ports: []Port{{IfIndex: 5, IfName: "5", AdminUp: true, LinkUp: true, SpeedMbps: 1000, PVID: 130, MACCount: 1}},
		Sightings: []MACSighting{{
			MAC: "aa:bb:cc:dd:ee:01", SourceKind: KindSwitch, PortName: "5", IfIndex: 5, VLANID: 130, PortMACCount: 1,
		}},
	}); err != nil {
		t.Fatalf("save edge: %v", err)
	}

	portSgts, err := store.ListPortSightings(ctx, edgeID, 5)
	if err != nil || len(portSgts) != 1 || portSgts[0].IP != "10.4.130.42" {
		t.Fatalf("ListPortSightings = (%+v, %v), want IP 10.4.130.42", portSgts, err)
	}
	locs, err := store.ResolveMACLocations(ctx, []string{"aa:bb:cc:dd:ee:01"})
	if err != nil || locs["aa:bb:cc:dd:ee:01"].IP != "10.4.130.42" {
		t.Fatalf("ResolveMACLocations = (%+v, %v), want IP 10.4.130.42", locs, err)
	}
	hits, err := store.SearchSightings(ctx, "10.4.130.42", 10)
	if err != nil || len(hits) != 1 || hits[0].MAC != "aa:bb:cc:dd:ee:01" {
		t.Fatalf("SearchSightings = (%+v, %v), want aa:bb:cc:dd:ee:01", hits, err)
	}
	arps, err := store.LookupARPIPs(ctx, []string{"AA-BB-CC-DD-EE-01"})
	if err != nil || arps["aa:bb:cc:dd:ee:01"] != "10.4.130.42" {
		t.Fatalf("LookupARPIPs = (%+v, %v), want 10.4.130.42", arps, err)
	}
}

func TestOUILookupAndListEndpoints(t *testing.T) {
	if v := LookupOUI("ec:8c:a2:25:9a:00"); !strings.Contains(v, "Ruckus") {
		t.Fatalf("LookupOUI(Ruckus) = %q", v)
	}
	if v := LookupOUI("00:10:49:4e:0e:2a"); !strings.Contains(v, "ShoreTel") {
		t.Fatalf("LookupOUI(ShoreTel) = %q", v)
	}
	if v := LookupOUI("02:aa:bb:cc:dd:ee"); v != "Randomized / local" {
		t.Fatalf("LookupOUI(local) = %q, want Randomized / local", v)
	}

	ctx := context.Background()
	sqldb, err := db.Open(ctx, filepath.Join(t.TempDir(), "ep.db"))
	if err != nil {
		t.Fatalf("open db: %v", err)
	}
	defer func() { _ = sqldb.Close() }()
	store := NewStore(sqldb)

	// One managed desktop + one unmanaged phone + one ARP-only device.
	if _, err := sqldb.ExecContext(ctx, `INSERT INTO devices (id, hostname, platform, primary_mac, first_seen_at, last_seen_at) VALUES ('d1', 'DSK-101', 'windows', '02:00:00:10:20:07', '2026-12-28T00:00:00Z', '2026-12-28T00:00:00Z')`); err != nil {
		t.Fatalf("insert device: %v", err)
	}
	if _, err := sqldb.ExecContext(ctx, `INSERT INTO device_nics (device_id, name, mac_normalized, adapter_type, is_virtual, link_up, last_seen_at) VALUES ('d1', 'Wi-Fi', '02:00:00:10:20:07', 'wifi', 0, 1, '2026-12-28T00:00:00Z')`); err != nil {
		t.Fatalf("insert nic: %v", err)
	}
	swID, err := store.AddDevice(ctx, Device{Name: "SW-A", Host: "10.4.50.1", Kind: KindSwitch})
	if err != nil {
		t.Fatalf("add switch: %v", err)
	}
	if err := store.SaveSwitchResult(ctx, swID, &SwitchPollResult{
		Ports: []Port{
			{IfIndex: 1, IfName: "1", AdminUp: true, LinkUp: true, PVID: 130, MACCount: 1},
			{IfIndex: 2, IfName: "2", AdminUp: true, LinkUp: true, PVID: 134, MACCount: 1},
		},
		Sightings: []MACSighting{
			{MAC: "02:00:00:10:20:07", SourceKind: KindSwitch, PortName: "1", IfIndex: 1, VLANID: 130, PortMACCount: 1},
			{MAC: "00:10:49:4e:0e:2a", SourceKind: KindSwitch, PortName: "2", IfIndex: 2, VLANID: 134, PortMACCount: 1},
		},
		ARPEntries: []ARPEntry{
			{MAC: "00:10:49:4e:0e:2a", IP: "10.10.20.55"},
			{MAC: "ec:8c:a2:25:9a:00", IP: "10.4.50.80"},
		},
	}); err != nil {
		t.Fatalf("save switch: %v", err)
	}

	all, sum, err := store.ListEndpoints(ctx, EndpointFilter{})
	if err != nil {
		t.Fatalf("ListEndpoints: %v", err)
	}
	if sum.Total != 3 || sum.Managed != 1 || sum.Unmanaged != 2 || sum.Wired != 2 || sum.ARPOnly != 1 || len(all) != 3 {
		t.Fatalf("unexpected summary: %+v len=%d", sum, len(all))
	}
	unmg, _, err := store.ListEndpoints(ctx, EndpointFilter{Scope: "unmanaged", Query: "shoretel"})
	if err != nil || len(unmg) != 1 || unmg[0].IP != "10.10.20.55" {
		t.Fatalf("vendor filter = (%+v, %v)", unmg, err)
	}
	arpOnly, _, err := store.ListEndpoints(ctx, EndpointFilter{Source: "arp"})
	if err != nil || len(arpOnly) != 1 || !strings.Contains(arpOnly[0].Vendor, "Ruckus") {
		t.Fatalf("arp filter = (%+v, %v)", arpOnly, err)
	}
}
