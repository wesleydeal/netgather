package network

import (
	"context"
	"fmt"
	"sort"
	"strings"
)

const (
	PortRoleAccess   = "access"
	PortRoleUplink   = "uplink"
	PortRoleDownlink = "downlink"
	PortRolePeer     = "peer"
	PortRoleAP       = "ap"
	PortRoleFirewall = "firewall"
)

// TopoNode represents one node in the campus network tree.
type TopoNode struct {
	Key         string   `json:"key"`
	Label       string   `json:"label"`
	SubLabel    string   `json:"sub_label,omitempty"`
	Kind        string   `json:"kind"` // "firewall", "switch", "unmanaged", "ap"
	DeviceID    int64    `json:"device_id,omitempty"`
	SwitchPort  string   `json:"switch_port,omitempty"`
	Depth       int      `json:"depth"`
	Status      string   `json:"status"` // "ok", "error", "pending", "offline", "external"
	ClientCount int      `json:"client_count,omitempty"`
	PortSummary string   `json:"port_summary,omitempty"`
	ParentKey   string   `json:"parent_key,omitempty"`
	X           float64  `json:"x"`
	Y           float64  `json:"y"`
	Width       float64  `json:"width"`
	Height      float64  `json:"height"`
	Children    []string `json:"-"`
}

// TopoEdge represents a single or aggregated (LAG) physical link between two nodes.
type TopoEdge struct {
	FromKey     string   `json:"from_key"`
	ToKey       string   `json:"to_key"`
	FromPorts   []string `json:"from_ports,omitempty"`
	ToPorts     []string `json:"to_ports,omitempty"`
	SpeedMbps   int      `json:"speed_mbps"`
	LinkCount   int      `json:"link_count"`
	Label       string   `json:"label"`
	Detail      string   `json:"detail"`
	Kind        string   `json:"kind"` // "firewall", "switch", "ap"
	FromPortIdx int      `json:"from_port_idx,omitempty"`
}

// PortClassification carries resolved directional role + peer link info for one switch port.
type PortClassification struct {
	Role         string // access, uplink, downlink, peer, ap, firewall
	PeerDeviceID int64  // non-zero when peer is a managed switch in network_devices
	PeerName     string
}

// Topology is the computed campus tree graph and per-port role map.
type Topology struct {
	Nodes     []TopoNode
	Edges     []TopoEdge
	PortRoles map[string]PortClassification // key: "<deviceID>:<ifIndex>"
	RootKey   string
	Width     float64
	Height    float64
}

func portRoleKey(deviceID int64, ifIndex int) string {
	return fmt.Sprintf("%d:%d", deviceID, ifIndex)
}

func isFirewallSysName(name string) bool {
	nl := strings.ToLower(strings.TrimSpace(name))
	for _, kw := range []string{"fw-", "forti", "firewall", "pfsense", "opnsense", "palo", "meraki-mx", "gw-"} {
		if strings.Contains(nl, kw) {
			return true
		}
	}
	return false
}

func isSwitchSysName(name string) bool {
	nl := strings.ToLower(strings.TrimSpace(name))
	for _, kw := range []string{"sw-", "switch", "mdf", "idf", "bdf", "core", "icx", "aruba", "procurve"} {
		if strings.Contains(nl, kw) {
			return true
		}
	}
	return false
}

func normalizePeerKey(name string) string {
	n := strings.ToLower(strings.TrimSpace(name))
	if dot := strings.IndexByte(n, '.'); dot > 0 {
		n = n[:dot]
	}
	return n
}

func formatSpeedShort(mbps int) string {
	if mbps >= 10000 {
		return fmt.Sprintf("%dG", mbps/1000)
	}
	if mbps >= 1000 {
		if mbps%1000 == 0 {
			return fmt.Sprintf("%dG", mbps/1000)
		}
		return fmt.Sprintf("%.1fG", float64(mbps)/1000)
	}
	if mbps > 0 {
		return fmt.Sprintf("%dM", mbps)
	}
	return ""
}

// BuildTopology computes switch-to-switch hierarchy, uplink/downlink/AP port roles,
// and overlap-free hierarchical X/Y coordinates for the pannable SVG tree view.
func (s *Store) BuildTopology(ctx context.Context, includeAPs bool) (*Topology, error) {
	devices, err := s.ListDevices(ctx)
	if err != nil {
		return nil, err
	}
	aps, err := s.ListAPs(ctx, 0)
	if err != nil {
		return nil, err
	}

	topo := &Topology{
		PortRoles: make(map[string]PortClassification),
	}

	switches := make(map[int64]Device)
	swKeyByID := make(map[int64]string)
	swIDByName := make(map[string]int64)
	nodeMap := make(map[string]*TopoNode)

	for _, d := range devices {
		if d.Kind != KindSwitch {
			continue
		}
		switches[d.ID] = d
		key := fmt.Sprintf("sw:%d", d.ID)
		swKeyByID[d.ID] = key
		for _, cand := range []string{d.Name, d.SysName, d.Host} {
			if nk := normalizePeerKey(cand); nk != "" {
				swIDByName[nk] = d.ID
			}
		}
		status := "pending"
		switch {
		case !d.Enabled:
			status = "offline"
		case d.LastError != "":
			status = "error"
		case d.LastSuccessAt != "":
			status = "ok"
		}
		sub := d.Model
		if sub == "" {
			sub = d.ModelHint
		}
		if d.Building != "" {
			if sub != "" {
				sub = sub + " · " + d.Building
			} else {
				sub = d.Building
			}
		}
		summary := ""
		if d.PortCount > 0 {
			summary = fmt.Sprintf("%d/%d up · %d MAC", d.UpPortCount, d.PortCount, d.MACCount)
		}
		nodeMap[key] = &TopoNode{
			Key:         key,
			Label:       d.DisplayName(),
			SubLabel:    sub,
			Kind:        "switch",
			DeviceID:    d.ID,
			Depth:       -1,
			Status:      status,
			PortSummary: summary,
			Width:       172,
			Height:      58,
		}
	}

	// Build AP lookup by normalized name (and MAC via existing uplink_reason/ResolveMACLocations).
	apByName := make(map[string]AP, len(aps))
	for _, ap := range aps {
		if ap.Name != "" {
			apByName[strings.ToLower(strings.TrimSpace(ap.Name))] = ap
		}
	}

	// Load all ports across managed switches.
	portsByDev := make(map[int64][]Port, len(switches))
	for id := range switches {
		ps, err := s.ListPorts(ctx, id)
		if err != nil {
			return nil, err
		}
		portsByDev[id] = ps
	}

	// Track edges aggregated by canonical pair (minKey|maxKey).
	type edgeAcc struct {
		aKey, bKey string
		aPorts     []string
		bPorts     []string
		aPortIdx   int
		speed      int
		count      int
		kind       string
	}
	edgeMap := make(map[string]*edgeAcc)
	adj := make(map[string]map[string]bool)
	addAdj := func(a, b string) {
		if a == b {
			return
		}
		if adj[a] == nil {
			adj[a] = make(map[string]bool)
		}
		if adj[b] == nil {
			adj[b] = make(map[string]bool)
		}
		adj[a][b] = true
		adj[b][a] = true
	}

	addEdge := func(fromKey, toKey, fromPort string, fromPortIdx, speed int, kind string) {
		a, b := fromKey, toKey
		rev := false
		if a > b {
			a, b = b, a
			rev = true
		}
		ek := a + "|" + b
		ea, ok := edgeMap[ek]
		if !ok {
			ea = &edgeAcc{aKey: a, bKey: b, kind: kind, speed: speed, aPortIdx: fromPortIdx}
			edgeMap[ek] = ea
		}
		if speed > ea.speed {
			ea.speed = speed
		}
		if !rev {
			if fromPort != "" && !containsStr(ea.aPorts, fromPort) {
				ea.aPorts = append(ea.aPorts, fromPort)
			}
			if ea.aPortIdx == 0 {
				ea.aPortIdx = fromPortIdx
			}
		} else {
			if fromPort != "" && !containsStr(ea.bPorts, fromPort) {
				ea.bPorts = append(ea.bPorts, fromPort)
			}
		}
		ea.count++
		addAdj(fromKey, toKey)
	}

	swWithFirewall := make(map[int64]bool)
	apParent := make(map[string]struct {
		swID     int64
		portName string
		portIdx  int
		speed    int
	})

	// First pass: discover links from LLDP + SmartZone AP associations.
	for devID, ports := range portsByDev {
		fromKey := swKeyByID[devID]
		for _, p := range ports {
			rk := portRoleKey(devID, p.IfIndex)
			if !p.LinkUp {
				continue
			}

			// 1. Firewall / router neighbor
			if p.LLDPSysName != "" && isFirewallSysName(p.LLDPSysName) {
				fwNorm := normalizePeerKey(p.LLDPSysName)
				fwKey := "fw:" + fwNorm
				if _, exists := nodeMap[fwKey]; !exists {
					nodeMap[fwKey] = &TopoNode{
						Key:      fwKey,
						Label:    strings.Split(p.LLDPSysName, ".")[0],
						SubLabel: "Firewall / Gateway",
						Kind:     "firewall",
						Depth:    -1,
						Status:   "external",
						Width:    168,
						Height:   50,
					}
				}
				topo.PortRoles[rk] = PortClassification{Role: PortRoleFirewall, PeerName: p.LLDPSysName}
				swWithFirewall[devID] = true
				addEdge(fromKey, fwKey, p.IfName, p.IfIndex, p.SpeedMbps, "firewall")
				continue
			}

			// 2. Managed switch neighbor
			if p.LLDPSysName != "" {
				if peerID, ok := swIDByName[normalizePeerKey(p.LLDPSysName)]; ok && peerID != devID {
					toKey := swKeyByID[peerID]
					topo.PortRoles[rk] = PortClassification{Role: PortRolePeer, PeerDeviceID: peerID, PeerName: switches[peerID].DisplayName()}
					addEdge(fromKey, toKey, p.IfName, p.IfIndex, p.SpeedMbps, "switch")
					continue
				}
			}

			// 3. SmartZone AP neighbor (by uplink_reason "ap:*", or LLDP sysName matching an AP)
			if strings.HasPrefix(p.UplinkReason, "ap:") {
				apName := strings.TrimPrefix(p.UplinkReason, "ap:")
				topo.PortRoles[rk] = PortClassification{Role: PortRoleAP, PeerName: apName}
				if ap, ok := apByName[strings.ToLower(strings.TrimSpace(apName))]; ok {
					apParent[ap.APMAC] = struct {
						swID     int64
						portName string
						portIdx  int
						speed    int
					}{devID, p.IfName, p.IfIndex, p.SpeedMbps}
				}
				continue
			}
			if p.LLDPSysName != "" {
				if ap, ok := apByName[strings.ToLower(strings.TrimSpace(p.LLDPSysName))]; ok {
					topo.PortRoles[rk] = PortClassification{Role: PortRoleAP, PeerName: ap.Name}
					apParent[ap.APMAC] = struct {
						swID     int64
						portName string
						portIdx  int
						speed    int
					}{devID, p.IfName, p.IfIndex, p.SpeedMbps}
					continue
				}
			}

			// 4. Unmanaged / unpolled switch neighbor discovered via LLDP
			if p.LLDPSysName != "" && isSwitchSysName(p.LLDPSysName) {
				uNorm := normalizePeerKey(p.LLDPSysName)
				uKey := "un:" + uNorm
				if _, exists := nodeMap[uKey]; !exists {
					nodeMap[uKey] = &TopoNode{
						Key:      uKey,
						Label:    p.LLDPSysName,
						SubLabel: "Unpolled switch",
						Kind:     "unmanaged",
						Depth:    -1,
						Status:   "external",
						Width:    158,
						Height:   48,
					}
				}
				topo.PortRoles[rk] = PortClassification{Role: PortRoleDownlink, PeerName: p.LLDPSysName}
				addEdge(fromKey, uKey, p.IfName, p.IfIndex, p.SpeedMbps, "switch")
				continue
			}

			// 5. Fallback: generic high-MAC uplink not yet matched to switch/AP
			if p.IsUplink {
				topo.PortRoles[rk] = PortClassification{Role: PortRoleUplink, PeerName: p.UplinkReason}
			} else {
				topo.PortRoles[rk] = PortClassification{Role: PortRoleAccess}
			}
		}
	}

	// Pick root node: prefer firewall node if present, else switch connected to firewall,
	// else switch with highest peer degree, else highest MAC count.
	rootKey := ""
	var fwKeys []string
	for k, n := range nodeMap {
		if n.Kind == "firewall" {
			fwKeys = append(fwKeys, k)
		}
	}
	sort.Strings(fwKeys)
	if len(fwKeys) > 0 {
		rootKey = fwKeys[0]
	} else {
		bestScore := -1
		for id, d := range switches {
			k := swKeyByID[id]
			deg := len(adj[k])
			score := deg*10000 + d.MACCount
			if swWithFirewall[id] {
				score += 1000000
			}
			if score > bestScore {
				bestScore = score
				rootKey = k
			}
		}
	}
	topo.RootKey = rootKey

	// BFS from root to assign tree depth + parent pointers for clean layout and uplink/downlink direction.
	visited := make(map[string]bool)
	bfs := func(start string) {
		if start == "" || visited[start] {
			return
		}
		queue := []string{start}
		visited[start] = true
		nodeMap[start].Depth = 0
		for len(queue) > 0 {
			cur := queue[0]
			queue = queue[1:]
			var nbrs []string
			for nb := range adj[cur] {
				if !visited[nb] {
					nbrs = append(nbrs, nb)
				}
			}
			sort.Slice(nbrs, func(i, j int) bool {
				return nodeMap[nbrs[i]].Label < nodeMap[nbrs[j]].Label
			})
			for _, nb := range nbrs {
				visited[nb] = true
				nodeMap[nb].Depth = nodeMap[cur].Depth + 1
				nodeMap[nb].ParentKey = cur
				nodeMap[cur].Children = append(nodeMap[cur].Children, nb)
				queue = append(queue, nb)
			}
		}
	}
	bfs(rootKey)

	// Any disconnected switches (e.g. pending/offline) still appear cleanly in a side row at depth 0/1.
	var unvisited []string
	for k, n := range nodeMap {
		if !visited[k] && n.Kind == "switch" {
			unvisited = append(unvisited, k)
		}
	}
	sort.Slice(unvisited, func(i, j int) bool {
		return nodeMap[unvisited[i]].Label < nodeMap[unvisited[j]].Label
	})
	for _, k := range unvisited {
		if !visited[k] {
			bfs(k)
		}
	}

	// Now classify every switch-to-switch port as UPLINK (toward root) or DOWNLINK (away from root)!
	for devID, ports := range portsByDev {
		myKey := swKeyByID[devID]
		myDepth := nodeMap[myKey].Depth
		for _, p := range ports {
			rk := portRoleKey(devID, p.IfIndex)
			cl, ok := topo.PortRoles[rk]
			if !ok || cl.PeerDeviceID == 0 {
				continue
			}
			peerKey := swKeyByID[cl.PeerDeviceID]
			peerDepth := nodeMap[peerKey].Depth
			switch {
			case peerDepth < myDepth:
				cl.Role = PortRoleUplink
			case peerDepth > myDepth:
				cl.Role = PortRoleDownlink
			default:
				cl.Role = PortRolePeer
			}
			topo.PortRoles[rk] = cl
		}
	}

	// Attach SmartZone APs as leaf nodes under their parent switch when requested.
	if includeAPs {
		for _, ap := range aps {
			par, ok := apParent[ap.APMAC]
			if !ok && ap.SwitchID > 0 {
				par.swID = ap.SwitchID
				par.portName = ap.SwitchPort
			}
			if par.swID == 0 {
				continue
			}
			parentKey := swKeyByID[par.swID]
			if parentNode := nodeMap[parentKey]; parentNode != nil {
				apKey := "ap:" + ap.APMAC
				st := "ok"
				if strings.Contains(strings.ToLower(ap.Status), "off") || strings.Contains(strings.ToLower(ap.Status), "disc") {
					st = "offline"
				}
				lbl := ap.Name
				if lbl == "" {
					lbl = ap.APMAC
				}
				nodeMap[apKey] = &TopoNode{
					Key:         apKey,
					Label:       lbl,
					SubLabel:    fmt.Sprintf("%s · %d clients", ap.Model, ap.ClientCount),
					Kind:        "ap",
					SwitchPort:  par.portName,
					Depth:       parentNode.Depth + 1,
					Status:      st,
					ClientCount: ap.ClientCount,
					ParentKey:   parentKey,
					Width:       146,
					Height:      42,
				}
				parentNode.Children = append(parentNode.Children, apKey)
				addEdge(parentKey, apKey, par.portName, par.portIdx, par.speed, "ap")
			}
		}
	}

	// Layout tree left-to-right (LR): wide campus fan-outs become clean stacked rows
	// so every switch, speed badge, and port pair is readable at ~100% zoom with zero overlap.
	const (
		padX     = 44.0
		padY     = 40.0
		gapY     = 14.0
		levelGap = 132.0 // horizontal channel between parent right edge and child left edge
		apGapY   = 8.0
		apColGap = 24.0
	)
	var roots []string
	for k, n := range nodeMap {
		if n.ParentKey == "" && n.Kind != "ap" {
			roots = append(roots, k)
		}
	}
	sort.Slice(roots, func(i, j int) bool {
		if roots[i] == rootKey {
			return true
		}
		if roots[j] == rootKey {
			return false
		}
		return nodeMap[roots[i]].Label < nodeMap[roots[j]].Label
	})

	// Measure each node's subtree height (children ordered leaf-switches cleanly, big subtrees centered).
	subHeight := make(map[string]float64)
	var calcHeight func(k string) float64
	calcHeight = func(k string) float64 {
		n := nodeMap[k]
		var kids []string
		for _, ck := range n.Children {
			if includeAPs || nodeMap[ck].Kind != "ap" {
				kids = append(kids, ck)
			}
		}
		if len(kids) == 0 {
			subHeight[k] = n.Height
			return n.Height
		}
		total := 0.0
		for i, ck := range kids {
			if i > 0 {
				if nodeMap[ck].Kind == "ap" {
					total += apGapY
				} else {
					total += gapY
				}
			}
			total += calcHeight(ck)
		}
		if total < n.Height {
			total = n.Height
		}
		subHeight[k] = total
		return total
	}

	// X is the node's left edge; Y is the node's top edge (simpler & cleaner for LR routing).
	var place func(k string, x, top float64)
	place = func(k string, x, top float64) {
		n := nodeMap[k]
		n.X = x
		n.Y = top + (subHeight[k]-n.Height)/2

		var swKids, apKids []string
		for _, ck := range n.Children {
			if nodeMap[ck].Kind == "ap" {
				if includeAPs {
					apKids = append(apKids, ck)
				}
			} else {
				swKids = append(swKids, ck)
			}
		}
		sort.Slice(swKids, func(i, j int) bool {
			return nodeMap[swKids[i]].Label < nodeMap[swKids[j]].Label
		})
		sort.Slice(apKids, func(i, j int) bool {
			return nodeMap[apKids[i]].Label < nodeMap[apKids[j]].Label
		})

		kids := append(swKids, apKids...)
		curY := top
		childX := x + n.Width + levelGap
		for i, ck := range kids {
			if i > 0 {
				if nodeMap[ck].Kind == "ap" {
					curY += apGapY
				} else {
					curY += gapY
				}
			}
			cx := childX
			if nodeMap[ck].Kind == "ap" && len(swKids) == 0 {
				cx = x + n.Width + apColGap + 60
			}
			place(ck, cx, curY)
			curY += subHeight[ck]
		}
	}

	curRootY := padY
	for i, rk := range roots {
		if i > 0 {
			curRootY += 32
		}
		h := calcHeight(rk)
		place(rk, padX, curRootY)
		curRootY += h
	}

	maxW, maxH := 900.0, 460.0
	for _, n := range nodeMap {
		if right := n.X + n.Width + padX; right > maxW {
			maxW = right
		}
		if bottom := n.Y + n.Height + padY; bottom > maxH {
			maxH = bottom
		}
	}

	// Build final sorted edges list oriented parent → child.
	for _, ea := range edgeMap {
		fromK, toK := ea.aKey, ea.bKey
		fromP, toP := ea.aPorts, ea.bPorts
		if nodeMap[fromK].Depth > nodeMap[toK].Depth {
			fromK, toK = toK, fromK
			fromP, toP = toP, fromP
		}
		sort.Strings(fromP)
		sort.Strings(toP)
		links := ea.count
		// Each bidirectional switch-switch link shows up once from each side; take max port count for label.
		if ea.kind == "switch" && (len(fromP) > 0 || len(toP) > 0) {
			links = len(fromP)
			if len(toP) > links {
				links = len(toP)
			}
		}
		if links < 1 {
			links = 1
		}
		spd := formatSpeedShort(ea.speed)
		lbl := spd
		if links > 1 && spd != "" {
			lbl = fmt.Sprintf("%d×%s", links, spd)
		} else if links > 1 {
			lbl = fmt.Sprintf("%d links", links)
		}
		detail := ""
		if len(fromP) > 0 && len(toP) > 0 {
			detail = strings.Join(fromP, ",") + " — " + strings.Join(toP, ",")
		} else if len(fromP) > 0 {
			detail = strings.Join(fromP, ",")
		} else if len(toP) > 0 {
			detail = strings.Join(toP, ",")
		}
		topo.Edges = append(topo.Edges, TopoEdge{
			FromKey:     fromK,
			ToKey:       toK,
			FromPorts:   fromP,
			ToPorts:     toP,
			SpeedMbps:   ea.speed,
			LinkCount:   links,
			Label:       lbl,
			Detail:      detail,
			Kind:        ea.kind,
			FromPortIdx: ea.aPortIdx,
		})
	}
	sort.Slice(topo.Edges, func(i, j int) bool {
		if topo.Edges[i].Kind != topo.Edges[j].Kind {
			return topo.Edges[i].Kind < topo.Edges[j].Kind
		}
		return topo.Edges[i].FromKey+topo.Edges[i].ToKey < topo.Edges[j].FromKey+topo.Edges[j].ToKey
	})

	for _, n := range nodeMap {
		topo.Nodes = append(topo.Nodes, *n)
	}
	sort.Slice(topo.Nodes, func(i, j int) bool {
		if topo.Nodes[i].Depth != topo.Nodes[j].Depth {
			return topo.Nodes[i].Depth < topo.Nodes[j].Depth
		}
		return topo.Nodes[i].Label < topo.Nodes[j].Label
	})
	topo.Width = maxW
	topo.Height = maxH
	return topo, nil
}

func containsStr(slice []string, s string) bool {
	for _, x := range slice {
		if x == s {
			return true
		}
	}
	return false
}
