package network

import (
	"context"
	"fmt"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/wesleydeal/netgather/internal/config"
	"github.com/wesleydeal/netgather/internal/ingest"
	"github.com/gosnmp/gosnmp"
)

const (
	oidSysDescr    = "1.3.6.1.2.1.1.1.0"
	oidSysUpTime   = "1.3.6.1.2.1.1.3.0"
	oidSysName     = "1.3.6.1.2.1.1.5.0"
	oidIfDescr     = "1.3.6.1.2.1.2.2.1.2"
	oidIfSpeed     = "1.3.6.1.2.1.2.2.1.5"
	oidIfAdminStat = "1.3.6.1.2.1.2.2.1.7"
	oidIfOperStat  = "1.3.6.1.2.1.2.2.1.8"
	oidIfName      = "1.3.6.1.2.1.31.1.1.1.1"
	oidIfHighSpeed = "1.3.6.1.2.1.31.1.1.1.15"
	oidIfAlias     = "1.3.6.1.2.1.31.1.1.1.18"

	oidDot1dBasePortIfIndex = "1.3.6.1.2.1.17.1.4.1.2"
	oidDot1dTpFdbPort       = "1.3.6.1.2.1.17.4.3.1.2"
	oidDot1qTpFdbPort       = "1.3.6.1.2.1.17.7.1.2.2.1.2"
	oidDot1qVlanFdbID       = "1.3.6.1.2.1.17.7.1.4.2.1.3"
	oidDot1qVlanStaticName  = "1.3.6.1.2.1.17.7.1.4.3.1.1"
	oidDot1qPvid            = "1.3.6.1.2.1.17.7.1.4.5.1.1"

	oidLLDPLocPortID   = "1.0.8802.1.1.2.1.3.7.1.3"
	oidLLDPLocPortDesc = "1.0.8802.1.1.2.1.3.7.1.4"
	oidLLDPRemPortIDSubtype = "1.0.8802.1.1.2.1.4.1.1.6"
	oidLLDPRemPortID        = "1.0.8802.1.1.2.1.4.1.1.7"
	oidLLDPRemPortDesc      = "1.0.8802.1.1.2.1.4.1.1.8"
	oidLLDPRemSysName       = "1.0.8802.1.1.2.1.4.1.1.9"
	oidLLDPRemChassis       = "1.0.8802.1.1.2.1.4.1.1.5"

	oidIPNetToMediaPhys    = "1.3.6.1.2.1.4.22.1.2"
	oidIPNetToPhysicalPhys = "1.3.6.1.2.1.4.35.1.4"
)

var (
	reProCurveModel = regexp.MustCompile(`\b(J[0-9]{4}[A-Z]|JL[0-9]{3}[A-Z]|ICX[0-9A-Z-]+)\b`)
	reProCurveStack = regexp.MustCompile(`\b(?:HP|Aruba|HPE)\s+([0-9]{4}[A-Z]?)\s+Switch\s+Stack\b`)
	reProCurveFW    = regexp.MustCompile(`\b([A-Z]{1,2}\.[0-9]{2}\.[0-9]{2}\.[0-9]{4}|Version\s+[0-9A-Za-z._-]+)\b`)
)

func buildSNMPClient(host string, port int, prof config.SNMPProfile, timeout time.Duration) (*gosnmp.GoSNMP, error) {
	if port <= 0 {
		port = 161
	}
	g := &gosnmp.GoSNMP{
		Target:    host,
		Port:      uint16(port),
		Transport: "udp",
		Timeout:   timeout,
		Retries:   1,
		MaxOids:   40,
	}
	if prof.Version == 2 {
		if prof.Community == "" {
			return nil, fmt.Errorf("SNMPv2c community is empty")
		}
		g.Version = gosnmp.Version2c
		g.Community = prof.Community
		return g, nil
	}

	g.Version = gosnmp.Version3
	g.SecurityModel = gosnmp.UserSecurityModel
	usm := &gosnmp.UsmSecurityParameters{
		UserName: prof.User,
	}
	if prof.User == "" {
		return nil, fmt.Errorf("SNMPv3 username is empty")
	}

	switch strings.ToUpper(prof.AuthProto) {
	case "", "NONE":
		usm.AuthenticationProtocol = gosnmp.NoAuth
	case "MD5":
		usm.AuthenticationProtocol = gosnmp.MD5
		usm.AuthenticationPassphrase = prof.AuthPass
	case "SHA", "SHA1", "SHA-1":
		usm.AuthenticationProtocol = gosnmp.SHA
		usm.AuthenticationPassphrase = prof.AuthPass
	case "SHA256", "SHA-256":
		usm.AuthenticationProtocol = gosnmp.SHA256
		usm.AuthenticationPassphrase = prof.AuthPass
	default:
		return nil, fmt.Errorf("unsupported SNMPv3 auth protocol %q", prof.AuthProto)
	}

	switch strings.ToUpper(prof.PrivProto) {
	case "", "NONE":
		usm.PrivacyProtocol = gosnmp.NoPriv
	case "DES":
		usm.PrivacyProtocol = gosnmp.DES
		usm.PrivacyPassphrase = prof.PrivPass
	case "AES", "AES128", "AES-128":
		usm.PrivacyProtocol = gosnmp.AES
		usm.PrivacyPassphrase = prof.PrivPass
	case "AES256", "AES-256":
		usm.PrivacyProtocol = gosnmp.AES256
		usm.PrivacyPassphrase = prof.PrivPass
	default:
		return nil, fmt.Errorf("unsupported SNMPv3 priv protocol %q", prof.PrivProto)
	}

	switch {
	case usm.AuthenticationProtocol != gosnmp.NoAuth && usm.PrivacyProtocol != gosnmp.NoPriv:
		g.MsgFlags = gosnmp.AuthPriv
	case usm.AuthenticationProtocol != gosnmp.NoAuth:
		g.MsgFlags = gosnmp.AuthNoPriv
	default:
		g.MsgFlags = gosnmp.NoAuthNoPriv
	}
	g.SecurityParameters = usm
	return g, nil
}

// walkOID tries BulkWalk first and falls back to Walk for older ProCurve builds (e.g. 2520G).
func walkOID(ctx context.Context, g *gosnmp.GoSNMP, root string) ([]gosnmp.SnmpPDU, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	pdus, err := g.BulkWalkAll(root)
	if err == nil {
		return pdus, nil
	}
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	return g.WalkAll(root)
}

func sanitizeSNMPText(raw []byte) string {
	if len(raw) == 0 {
		return ""
	}
	// Many embedded devices (e.g. Rauland TeleCenter) NUL-terminate OCTET STRINGs.
	var out strings.Builder
	out.Grow(len(raw))
	for len(raw) > 0 {
		r, size := utf8.DecodeRune(raw)
		raw = raw[size:]
		if r == utf8.RuneError && size == 1 {
			continue
		}
		if r == 0 || (r < 0x20 && r != ' ' && r != '\t') || r == 0x7f {
			continue
		}
		out.WriteRune(r)
	}
	return strings.TrimSpace(out.String())
}

func isPrintableASCII(raw []byte) bool {
	for _, b := range raw {
		if b < 0x20 || b > 0x7e {
			return false
		}
	}
	return true
}

func pduRawBytes(p gosnmp.SnmpPDU) ([]byte, bool) {
	switch v := p.Value.(type) {
	case []byte:
		return v, true
	case string:
		return []byte(v), true
	default:
		return nil, false
	}
}

func formatLLDPPortID(subtype int, p gosnmp.SnmpPDU) string {
	raw, ok := pduRawBytes(p)
	if !ok {
		return pduString(p)
	}
	switch subtype {
	case 3: // macAddress
		if len(raw) == 6 {
			return fmt.Sprintf("%02x:%02x:%02x:%02x:%02x:%02x", raw[0], raw[1], raw[2], raw[3], raw[4], raw[5])
		}
	case 4: // networkAddress
		if len(raw) == 5 && raw[0] == 1 {
			return fmt.Sprintf("%d.%d.%d.%d", raw[1], raw[2], raw[3], raw[4])
		}
	case 0: // subtype unavailable — detect raw 6-byte binary MACs
		if len(raw) == 6 && !isPrintableASCII(raw) {
			return fmt.Sprintf("%02x:%02x:%02x:%02x:%02x:%02x", raw[0], raw[1], raw[2], raw[3], raw[4], raw[5])
		}
	}
	if len(raw) == 6 && !isPrintableASCII(raw) {
		return fmt.Sprintf("%02x:%02x:%02x:%02x:%02x:%02x", raw[0], raw[1], raw[2], raw[3], raw[4], raw[5])
	}
	return sanitizeSNMPText(raw)
}

func pduString(p gosnmp.SnmpPDU) string {
	switch v := p.Value.(type) {
	case []byte:
		return sanitizeSNMPText(v)
	case string:
		return sanitizeSNMPText([]byte(v))
	case nil:
		return ""
	default:
		return sanitizeSNMPText([]byte(fmt.Sprintf("%v", v)))
	}
}

func pduInt(p gosnmp.SnmpPDU) int {
	if p.Value == nil {
		return 0
	}
	return int(gosnmp.ToBigInt(p.Value).Int64())
}

func oidSuffix(full, root string) string {
	f := strings.TrimPrefix(full, ".")
	r := strings.TrimPrefix(root, ".")
	if f == r || !strings.HasPrefix(f, r+".") {
		return ""
	}
	return f[len(r)+1:]
}

func parseSubIDs(suffix string) []int {
	if suffix == "" {
		return nil
	}
	parts := strings.Split(suffix, ".")
	out := make([]int, 0, len(parts))
	for _, pt := range parts {
		n, err := strconv.Atoi(pt)
		if err != nil {
			return nil
		}
		out = append(out, n)
	}
	return out
}

// ParseDot1qVlanFdbID parses "<timeMark>.<vlanId>" and returns vlanId.
func ParseDot1qVlanFdbID(full, root string) (vlanID int, ok bool) {
	ids := parseSubIDs(oidSuffix(full, root))
	if len(ids) < 2 {
		return 0, false
	}
	vid := ids[len(ids)-1]
	if vid <= 0 || vid > 4094 {
		return 0, false
	}
	return vid, true
}

// ParseDot1qFDBOID parses "<fdbId>.<m0>.<m1>.<m2>.<m3>.<m4>.<m5>" into FDB ID and normalized MAC.
// On ProCurve/ArubaOS-Switch, fdbId is an internal table index mapped to 802.1Q VLAN ID via dot1qVlanFdbId.
func ParseDot1qFDBOID(full, root string) (vlan int, mac string, ok bool) {
	ids := parseSubIDs(oidSuffix(full, root))
	if len(ids) != 7 {
		return 0, "", false
	}
	for i := 1; i < 7; i++ {
		if ids[i] < 0 || ids[i] > 255 {
			return 0, "", false
		}
	}
	return ids[0], fmt.Sprintf("%02x:%02x:%02x:%02x:%02x:%02x", ids[1], ids[2], ids[3], ids[4], ids[5], ids[6]), true
}

// ParseDot1dFDBOID parses "<m0>.<m1>.<m2>.<m3>.<m4>.<m5>" into a normalized MAC.
func ParseDot1dFDBOID(full, root string) (mac string, ok bool) {
	ids := parseSubIDs(oidSuffix(full, root))
	if len(ids) != 6 {
		return "", false
	}
	for _, b := range ids {
		if b < 0 || b > 255 {
			return "", false
		}
	}
	return fmt.Sprintf("%02x:%02x:%02x:%02x:%02x:%02x", ids[0], ids[1], ids[2], ids[3], ids[4], ids[5]), true
}

// ParseLLDPRemPort parses "<timeMark>.<localPortNum>.<remIndex>" and returns localPortNum.
func ParseLLDPRemLocalPort(full, root string) (localPort int, ok bool) {
	ids := parseSubIDs(oidSuffix(full, root))
	if len(ids) < 3 {
		return 0, false
	}
	return ids[1], true
}

func parseSysDescrMeta(descr string) (model, fw string) {
	if m := reProCurveModel.FindString(descr); m != "" {
		model = m
	} else if sm := reProCurveStack.FindStringSubmatch(descr); len(sm) == 2 {
		model = sm[1] + " Stack"
	}
	if f := reProCurveFW.FindString(descr); f != "" {
		fw = strings.TrimSpace(strings.TrimPrefix(f, "Version"))
	}
	return model, fw
}

func isLikelyUplinkSysName(name string) bool {
	nl := strings.ToLower(strings.TrimSpace(name))
	if nl == "" {
		return false
	}
	for _, kw := range []string{"sw-", "switch", "mdf", "idf", "core", "icx", "aruba", "procurve", "ap-", "ruckus", "r510", "r610", "r650", "r710", "r720", "r750", "r850", "t310", "t610", "h510"} {
		if strings.Contains(nl, kw) {
			return true
		}
	}
	return false
}

// PollSwitch queries one ArubaOS-Switch / ProCurve / FastIron ICX switch over read-only SNMP.
func PollSwitch(ctx context.Context, dev Device, prof config.SNMPProfile, timeout time.Duration, uplinkMACThreshold int) (*SwitchPollResult, error) {
	g, err := buildSNMPClient(dev.Host, dev.Port, prof, timeout)
	if err != nil {
		return nil, err
	}
	g.Context = ctx
	if err := g.Connect(); err != nil {
		return nil, fmt.Errorf("snmp connect: %w", err)
	}
	defer func() { _ = g.Conn.Close() }()

	res := &SwitchPollResult{}
	if pkt, err := g.Get([]string{oidSysDescr, oidSysName, oidSysUpTime}); err == nil && pkt != nil {
		for _, v := range pkt.Variables {
			switch strings.TrimPrefix(v.Name, ".") {
			case oidSysDescr:
				res.SysDescr = pduString(v)
			case oidSysName:
				res.SysName = pduString(v)
			case oidSysUpTime:
				if v.Value != nil {
					res.UptimeSeconds = gosnmp.ToBigInt(v.Value).Int64() / 100
				}
			}
		}
	} else if err != nil {
		return nil, fmt.Errorf("snmp system get: %w", err)
	}
	res.Model, res.Firmware = parseSysDescrMeta(res.SysDescr)
	if res.Model == "" && dev.ModelHint != "" {
		res.Model = dev.ModelHint
	}

	// Interface tables
	ifNames := make(map[int]string)
	ifDescrs := make(map[int]string)
	ifAliases := make(map[int]string)
	ifAdmin := make(map[int]int)
	ifOper := make(map[int]int)
	ifHighSpd := make(map[int]int)
	ifSpd := make(map[int]int)

	if pdus, err := walkOID(ctx, g, oidIfName); err == nil {
		for _, p := range pdus {
			if idx, err := strconv.Atoi(oidSuffix(p.Name, oidIfName)); err == nil {
				ifNames[idx] = pduString(p)
			}
		}
	}
	if pdus, err := walkOID(ctx, g, oidIfDescr); err == nil {
		for _, p := range pdus {
			if idx, err := strconv.Atoi(oidSuffix(p.Name, oidIfDescr)); err == nil {
				ifDescrs[idx] = pduString(p)
			}
		}
	}
	if pdus, err := walkOID(ctx, g, oidIfAlias); err == nil {
		for _, p := range pdus {
			if idx, err := strconv.Atoi(oidSuffix(p.Name, oidIfAlias)); err == nil {
				ifAliases[idx] = pduString(p)
			}
		}
	}
	if pdus, err := walkOID(ctx, g, oidIfAdminStat); err == nil {
		for _, p := range pdus {
			if idx, err := strconv.Atoi(oidSuffix(p.Name, oidIfAdminStat)); err == nil {
				ifAdmin[idx] = pduInt(p)
			}
		}
	}
	if pdus, err := walkOID(ctx, g, oidIfOperStat); err == nil {
		for _, p := range pdus {
			if idx, err := strconv.Atoi(oidSuffix(p.Name, oidIfOperStat)); err == nil {
				ifOper[idx] = pduInt(p)
			}
		}
	}
	if pdus, err := walkOID(ctx, g, oidIfHighSpeed); err == nil {
		for _, p := range pdus {
			if idx, err := strconv.Atoi(oidSuffix(p.Name, oidIfHighSpeed)); err == nil {
				ifHighSpd[idx] = pduInt(p)
			}
		}
	}
	if len(ifHighSpd) == 0 {
		if pdus, err := walkOID(ctx, g, oidIfSpeed); err == nil {
			for _, p := range pdus {
				if idx, err := strconv.Atoi(oidSuffix(p.Name, oidIfSpeed)); err == nil {
					ifSpd[idx] = pduInt(p) / 1_000_000
				}
			}
		}
	}

	// Bridge port -> ifIndex mapping
	bpToIf := make(map[int]int)
	if pdus, err := walkOID(ctx, g, oidDot1dBasePortIfIndex); err == nil {
		for _, p := range pdus {
			if bp, err := strconv.Atoi(oidSuffix(p.Name, oidDot1dBasePortIfIndex)); err == nil {
				bpToIf[bp] = pduInt(p)
			}
		}
	}

	// VLAN names & PVIDs (indexed by bridge port)
	vlanNames := make(map[int]string)
	if pdus, err := walkOID(ctx, g, oidDot1qVlanStaticName); err == nil {
		for _, p := range pdus {
			if vid, err := strconv.Atoi(oidSuffix(p.Name, oidDot1qVlanStaticName)); err == nil {
				vlanNames[vid] = pduString(p)
			}
		}
	}
	pvidByBP := make(map[int]int)
	if pdus, err := walkOID(ctx, g, oidDot1qPvid); err == nil {
		for _, p := range pdus {
			if bp, err := strconv.Atoi(oidSuffix(p.Name, oidDot1qPvid)); err == nil {
				pvidByBP[bp] = pduInt(p)
			}
		}
	}
	pvidByIf := make(map[int]int)
	for bp, pvid := range pvidByBP {
		if ifIdx, ok := bpToIf[bp]; ok {
			pvidByIf[ifIdx] = pvid
		} else {
			pvidByIf[bp] = pvid
		}
	}

	// Build physical port list
	ifSet := make(map[int]bool, len(ifNames)+len(ifDescrs))
	for idx := range ifNames {
		ifSet[idx] = true
	}
	for idx := range ifDescrs {
		ifSet[idx] = true
	}
	ifNameByIdx := make(map[int]string, len(ifSet))
	portByIfIdx := make(map[int]*Port, len(ifSet))
	for idx := range ifSet {
		name := ifNames[idx]
		if name == "" {
			name = ifDescrs[idx]
		}
		// Normalize FastIron "GigabitEthernet1/1/1" -> "1/1/1" if needed
		if strings.HasPrefix(name, "GigabitEthernet") {
			name = strings.TrimPrefix(name, "GigabitEthernet")
		} else if strings.HasPrefix(name, "10GigabitEthernet") {
			name = strings.TrimPrefix(name, "10GigabitEthernet")
		}
		ifNameByIdx[idx] = name
		if !isPhysicalSwitchPort(name) {
			continue
		}
		spd := ifHighSpd[idx]
		if spd == 0 {
			spd = ifSpd[idx]
		}
		pvid := pvidByIf[idx]
		port := Port{
			IfIndex:   idx,
			IfName:    name,
			IfAlias:   ifAliases[idx],
			AdminUp:   ifAdmin[idx] == 1,
			LinkUp:    ifOper[idx] == 1,
			SpeedMbps: spd,
			PVID:      pvid,
			VLANName:  vlanNames[pvid],
		}
		res.Ports = append(res.Ports, port)
	}
	for i := range res.Ports {
		portByIfIdx[res.Ports[i].IfIndex] = &res.Ports[i]
	}

	// LLDP local port -> ifIndex resolution (matches by name/descr, falls back to local port number).
	ifByName := make(map[string]int, len(ifNameByIdx)*2)
	for idx, nm := range ifNameByIdx {
		ifByName[strings.ToLower(nm)] = idx
	}
	for idx, desc := range ifDescrs {
		ifByName[strings.ToLower(desc)] = idx
	}
	lldpLocToIf := make(map[int]int)
	for _, root := range []string{oidLLDPLocPortID, oidLLDPLocPortDesc} {
		if pdus, err := walkOID(ctx, g, root); err == nil {
			for _, p := range pdus {
				lp, err := strconv.Atoi(oidSuffix(p.Name, root))
				if err != nil {
					continue
				}
				if _, exists := lldpLocToIf[lp]; exists {
					continue
				}
				val := strings.ToLower(pduString(p))
				if idx, ok := ifByName[val]; ok {
					lldpLocToIf[lp] = idx
				}
			}
		}
	}

	resolveLLDPIf := func(localPort int) int {
		if idx, ok := lldpLocToIf[localPort]; ok {
			return idx
		}
		if _, ok := portByIfIdx[localPort]; ok {
			return localPort
		}
		if idx, ok := bpToIf[localPort]; ok {
			return idx
		}
		return localPort
	}

	remPortSubtypes := make(map[string]int)
	if pdus, err := walkOID(ctx, g, oidLLDPRemPortIDSubtype); err == nil {
		for _, p := range pdus {
			if sfx := oidSuffix(p.Name, oidLLDPRemPortIDSubtype); sfx != "" {
				remPortSubtypes[sfx] = pduInt(p)
			}
		}
	}
	if pdus, err := walkOID(ctx, g, oidLLDPRemSysName); err == nil {
		for _, p := range pdus {
			if lp, ok := ParseLLDPRemLocalPort(p.Name, oidLLDPRemSysName); ok {
				if port := portByIfIdx[resolveLLDPIf(lp)]; port != nil {
					port.LLDPSysName = pduString(p)
				}
			}
		}
	}
	if pdus, err := walkOID(ctx, g, oidLLDPRemPortID); err == nil {
		for _, p := range pdus {
			if lp, ok := ParseLLDPRemLocalPort(p.Name, oidLLDPRemPortID); ok {
				if port := portByIfIdx[resolveLLDPIf(lp)]; port != nil {
					sfx := oidSuffix(p.Name, oidLLDPRemPortID)
					port.LLDPPortID = formatLLDPPortID(remPortSubtypes[sfx], p)
				}
			}
		}
	}
	if pdus, err := walkOID(ctx, g, oidLLDPRemPortDesc); err == nil {
		for _, p := range pdus {
			if lp, ok := ParseLLDPRemLocalPort(p.Name, oidLLDPRemPortDesc); ok {
				if port := portByIfIdx[resolveLLDPIf(lp)]; port != nil {
					port.LLDPPortDesc = pduString(p)
				}
			}
		}
	}

	// FDB ID -> 802.1Q VLAN ID mapping (dot1qTpFdbPort is indexed by dot1qFdbId, NOT vlanId!).
	fdbToVLAN := make(map[int]int)
	if pdus, err := walkOID(ctx, g, oidDot1qVlanFdbID); err == nil {
		for _, p := range pdus {
			if vid, ok := ParseDot1qVlanFdbID(p.Name, oidDot1qVlanFdbID); ok {
				if fdbID := pduInt(p); fdbID > 0 {
					// If multiple VLANs share an FDB (SVL), keep the first or leave mapped cleanly.
					if _, exists := fdbToVLAN[fdbID]; !exists {
						fdbToVLAN[fdbID] = vid
					}
				}
			}
		}
	}

	// MAC Forwarding Database (Q-BRIDGE-MIB preferred, BRIDGE-MIB fallback)
	type rawEntry struct {
		mac   string
		vlan  int
		ifIdx int
	}
	var fdb []rawEntry
	seen := make(map[string]bool)

	if pdus, err := walkOID(ctx, g, oidDot1qTpFdbPort); err == nil && len(pdus) > 0 {
		for _, p := range pdus {
			fdbID, mac, ok := ParseDot1qFDBOID(p.Name, oidDot1qTpFdbPort)
			if !ok {
				continue
			}
			bp := pduInt(p)
			if bp <= 0 {
				continue
			}
			ifIdx := bpToIf[bp]
			if ifIdx == 0 {
				ifIdx = bp
			}
			norm := ingest.NormalizeMAC(mac)
			if norm == "" {
				continue
			}
			vlan := fdbToVLAN[fdbID]
			if vlan == 0 {
				vlan = fdbID
			}
			key := fmt.Sprintf("%s|%d|%d", norm, ifIdx, vlan)
			if seen[key] {
				continue
			}
			seen[key] = true
			fdb = append(fdb, rawEntry{mac: norm, vlan: vlan, ifIdx: ifIdx})
		}
	}
	if len(fdb) == 0 {
		if pdus, err := walkOID(ctx, g, oidDot1dTpFdbPort); err == nil {
			for _, p := range pdus {
				mac, ok := ParseDot1dFDBOID(p.Name, oidDot1dTpFdbPort)
				if !ok {
					continue
				}
				bp := pduInt(p)
				if bp <= 0 {
					continue
				}
				ifIdx := bpToIf[bp]
				if ifIdx == 0 {
					ifIdx = bp
				}
				norm := ingest.NormalizeMAC(mac)
				if norm == "" {
					continue
				}
				vlan := pvidByIf[ifIdx]
				key := fmt.Sprintf("%s|%d|%d", norm, ifIdx, vlan)
				if seen[key] {
					continue
				}
				seen[key] = true
				fdb = append(fdb, rawEntry{mac: norm, vlan: vlan, ifIdx: ifIdx})
			}
		}
	}

	// Count unique MACs per port and mark uplinks.
	macsPerIf := make(map[int]map[string]bool)
	for _, e := range fdb {
		if macsPerIf[e.ifIdx] == nil {
			macsPerIf[e.ifIdx] = make(map[string]bool)
		}
		macsPerIf[e.ifIdx][e.mac] = true
	}

	if uplinkMACThreshold <= 0 {
		uplinkMACThreshold = 16
	}
	uplinkIf := make(map[int]bool)
	for i := range res.Ports {
		p := &res.Ports[i]
		p.MACCount = len(macsPerIf[p.IfIndex])
		if p.LLDPSysName != "" && isLikelyUplinkSysName(p.LLDPSysName) {
			p.IsUplink = true
			p.UplinkReason = "lldp:" + p.LLDPSysName
			uplinkIf[p.IfIndex] = true
		} else if p.MACCount >= uplinkMACThreshold {
			p.IsUplink = true
			p.UplinkReason = fmt.Sprintf("mac-count:%d", p.MACCount)
			uplinkIf[p.IfIndex] = true
		}
	}

	// ARP table (ipNetToMediaPhysAddress preferred, RFC4293 ipNetToPhysicalPhysAddress fallback).
	arpByMAC := make(map[string]string)
	addARP := func(ip, mac string) {
		if !isUsableARPIP(ip) {
			return
		}
		norm := ingest.NormalizeMAC(mac)
		if norm == "" {
			return
		}
		if _, exists := arpByMAC[norm]; !exists {
			arpByMAC[norm] = ip
		}
	}
	if pdus, err := walkOID(ctx, g, oidIPNetToMediaPhys); err == nil {
		for _, p := range pdus {
			ip, ok := ParseIPNetToMediaOID(p.Name, oidIPNetToMediaPhys)
			if !ok {
				continue
			}
			if raw, ok := pduRawBytes(p); ok && len(raw) == 6 {
				addARP(ip, fmt.Sprintf("%02x:%02x:%02x:%02x:%02x:%02x", raw[0], raw[1], raw[2], raw[3], raw[4], raw[5]))
			}
		}
	}
	if len(arpByMAC) == 0 {
		if pdus, err := walkOID(ctx, g, oidIPNetToPhysicalPhys); err == nil {
			for _, p := range pdus {
				ip, ok := ParseIPNetToPhysicalOID(p.Name, oidIPNetToPhysicalPhys)
				if !ok {
					continue
				}
				if raw, ok := pduRawBytes(p); ok && len(raw) == 6 {
					addARP(ip, fmt.Sprintf("%02x:%02x:%02x:%02x:%02x:%02x", raw[0], raw[1], raw[2], raw[3], raw[4], raw[5]))
				}
			}
		}
	}
	for mac, ip := range arpByMAC {
		res.ARPEntries = append(res.ARPEntries, ARPEntry{MAC: mac, IP: ip})
	}

	// Emit MAC sightings (skip LAG/VLAN pseudo-ports unless physical).
	now := time.Now().UTC().Format(time.RFC3339)
	for _, e := range fdb {
		p := portByIfIdx[e.ifIdx]
		portName := ifNameByIdx[e.ifIdx]
		if portName == "" {
			portName = fmt.Sprintf("if%d", e.ifIdx)
		}
		isUp := uplinkIf[e.ifIdx]
		if p == nil && strings.HasPrefix(strings.ToLower(portName), "trk") {
			isUp = true
		}
		if p == nil && strings.HasPrefix(strings.ToLower(portName), "lag") {
			isUp = true
		}
		if p == nil && !isUp {
			continue
		}
		vlan := e.vlan
		if vlan == 0 && p != nil {
			vlan = p.PVID
		}
		res.Sightings = append(res.Sightings, MACSighting{
			MAC:          e.mac,
			SourceKind:   KindSwitch,
			PortName:     portName,
			IfIndex:      e.ifIdx,
			VLANID:       vlan,
			IP:           arpByMAC[e.mac],
			IsUplink:     isUp,
			PortMACCount: len(macsPerIf[e.ifIdx]),
			FirstSeenAt:  now,
			LastSeenAt:   now,
		})
	}

	sortPorts(res.Ports)
	return res, nil
}

// ParseIPNetToMediaOID parses "<ifIndex>.<a>.<b>.<c>.<d>" and returns the IPv4 string.
func ParseIPNetToMediaOID(full, root string) (string, bool) {
	ids := parseSubIDs(oidSuffix(full, root))
	if len(ids) < 5 {
		return "", false
	}
	oct := ids[len(ids)-4:]
	for _, b := range oct {
		if b < 0 || b > 255 {
			return "", false
		}
	}
	return fmt.Sprintf("%d.%d.%d.%d", oct[0], oct[1], oct[2], oct[3]), true
}

// ParseIPNetToPhysicalOID parses "<ifIndex>.<addrType=1>.<addrLen=4>.<a>.<b>.<c>.<d>" and returns the IPv4 string.
func ParseIPNetToPhysicalOID(full, root string) (string, bool) {
	ids := parseSubIDs(oidSuffix(full, root))
	if len(ids) < 7 {
		return "", false
	}
	if ids[1] != 1 || ids[2] != 4 {
		return "", false
	}
	oct := ids[3:7]
	for _, b := range oct {
		if b < 0 || b > 255 {
			return "", false
		}
	}
	return fmt.Sprintf("%d.%d.%d.%d", oct[0], oct[1], oct[2], oct[3]), true
}

func isUsableARPIP(raw string) bool {
	addr, err := netip.ParseAddr(strings.TrimSpace(raw))
	if err != nil || !addr.Is4() {
		return false
	}
	if addr.IsUnspecified() || addr.IsLoopback() || addr.IsLinkLocalUnicast() || addr.IsMulticast() {
		return false
	}
	b := addr.As4()
	if b[3] == 255 {
		return false
	}
	return true
}
