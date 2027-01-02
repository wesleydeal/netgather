package network

import (
	"sort"
	"strconv"
	"strings"
)

const (
	KindSwitch    = "switch"
	KindSmartZone = "smartzone"
)

// Device represents a managed switch or wireless controller in network_devices.
type Device struct {
	ID            int64  `json:"id"`
	Name          string `json:"name"`
	Host          string `json:"host"`
	Kind          string `json:"kind"`
	Profile       string `json:"profile"`
	Port          int    `json:"port"`
	Building      string `json:"building"`
	ModelHint     string `json:"modelHint"`
	Enabled       bool   `json:"enabled"`
	SysName       string `json:"sysName"`
	SysDescr      string `json:"-"`
	Model         string `json:"model"`
	Firmware      string `json:"firmware"`
	UptimeSeconds int64  `json:"uptimeSeconds"`
	LastPolledAt  string `json:"lastPolledAt"`
	LastSuccessAt string `json:"lastSuccessAt"`
	LastError     string `json:"lastError"`
	PortCount     int    `json:"portCount"`
	UpPortCount   int    `json:"upPortCount"`
	MACCount      int    `json:"macCount"`
	APCount       int    `json:"apCount"`
	ClientCount   int    `json:"clientCount"`
	CreatedAt     string `json:"-"`
}

func (d Device) DisplayName() string {
	if d.Name != "" {
		return d.Name
	}
	if d.SysName != "" {
		return d.SysName
	}
	return d.Host
}

// Port represents a physical switch port row in network_ports.
type Port struct {
	ID           int64  `json:"-"`
	DeviceID     int64  `json:"-"`
	IfIndex      int    `json:"ifIndex"`
	IfName       string `json:"ifName"`
	IfAlias      string `json:"ifAlias"`
	AdminUp      bool   `json:"adminUp"`
	LinkUp       bool   `json:"linkUp"`
	SpeedMbps    int    `json:"speedMbps"`
	PVID         int    `json:"pvid"`
	VLANName     string `json:"vlanName"`
	IsUplink     bool   `json:"isUplink"`
	UplinkReason string `json:"uplinkReason"`
	LLDPSysName  string `json:"lldpSysName"`
	LLDPPortID   string `json:"lldpPortId"`
	LLDPPortDesc string `json:"lldpPortDesc"`
	MACCount     int    `json:"macCount"`
	UpdatedAt    string `json:"-"`
	Module       string `json:"module"`
	PortNum      int    `json:"portNum"`
}

// AP represents a Ruckus AP managed by a SmartZone controller.
type AP struct {
	ID             int64  `json:"id"`
	ControllerID   int64  `json:"controllerId"`
	ControllerName string `json:"controllerName"`
	APMAC          string `json:"apMac"`
	Name           string `json:"name"`
	Model          string `json:"model"`
	Serial         string `json:"serial"`
	IP             string `json:"ip"`
	ZoneName       string `json:"zoneName"`
	APGroup        string `json:"apGroup"`
	Status         string `json:"status"`
	Firmware       string `json:"firmware"`
	ClientCount    int    `json:"clientCount"`
	UpdatedAt      string `json:"-"`
	SwitchID       int64  `json:"switchId"`
	SwitchName     string `json:"switchName"`
	SwitchPort     string `json:"switchPort"`
}

// MACSighting records a normalized MAC seen on a switch port or SmartZone AP.
type MACSighting struct {
	MAC           string `json:"mac"`
	Vendor        string `json:"vendor"`
	SourceKind    string `json:"sourceKind"` // "switch" or "wireless"
	NetDeviceID   int64  `json:"netDeviceId"`
	NetDeviceName string `json:"netDeviceName"`
	PortName      string `json:"portName"`
	IfIndex       int    `json:"ifIndex"`
	VLANID        int    `json:"vlanId"`
	APMAC         string `json:"apMac"`
	SSID          string `json:"ssid"`
	Radio         string `json:"radio"`
	RSSI          int    `json:"rssi"`
	IP            string `json:"ip"`
	Hostname      string `json:"hostname"`
	IsUplink      bool   `json:"isUplink"`
	PortMACCount  int    `json:"portMacCount"`
	FirstSeenAt   string `json:"-"`
	LastSeenAt    string `json:"lastSeenAt"`
	// Populated when joining against Windows inventory
	WindowsDeviceID   string `json:"windowsDeviceId"`
	WindowsDeviceHost string `json:"windowsDeviceHost"`
}

// LocationMatch is the best resolved network attachment point for a device.
type LocationMatch struct {
	SourceKind    string `json:"sourceKind"` // "wireless" or "switch"
	NetDeviceID   int64  `json:"netDeviceId"`
	NetDeviceName string `json:"netDeviceName"`
	PortName      string `json:"portName"` // switch port (e.g. A3, 1/1/12) or AP name
	VLANID        int    `json:"vlanId,omitempty"`
	SSID          string `json:"ssid,omitempty"`
	Radio         string `json:"radio,omitempty"`
	RSSI          int    `json:"rssi,omitempty"`
	IP            string `json:"ip,omitempty"`
	LastSeenAt    string `json:"lastSeenAt"`
	MAC           string `json:"mac"`
	ShortLabel    string `json:"shortLabel"` // e.g. "SW-MDF-A · A3" or "AP-HS-204 (Staff)"
}

// ARPEntry maps a normalized MAC address to an IPv4 address learned from a switch ARP table.
type ARPEntry struct {
	MAC string
	IP  string
}

// EndpointFilter controls filtering for the deduplicated /network/endpoints view.
type EndpointFilter struct {
	Query       string
	Scope       string // "all", "managed", "unmanaged"
	Source      string // "all", "wired", "wireless", "arp"
	VLAN        int
	NetDeviceID int64
}

// EndpointSummary holds aggregate counts across all known network endpoints.
type EndpointSummary struct {
	Total     int
	Managed   int
	Unmanaged int
	Wired     int
	Wireless  int
	ARPOnly   int
	VLANs     []int
}

// SwitchPollResult is returned by PollSwitch before persisting.
type SwitchPollResult struct {
	SysName       string
	SysDescr      string
	Model         string
	Firmware      string
	UptimeSeconds int64
	Ports         []Port
	Sightings     []MACSighting
	ARPEntries    []ARPEntry
}

// SmartZonePollResult is returned by PollSmartZone before persisting.
type SmartZonePollResult struct {
	Model     string
	Firmware  string
	APs       []AP
	Sightings []MACSighting
}

// ParsePortGroup splits switch port names into a grouping label and numeric index
// so ProCurve (A1..A24), Aruba/Fixed (1..48 or 1/1..1/48), and FastIron (1/1/1..1/1/48)
// render cleanly in physical order.
func ParsePortGroup(name string) (group string, num int) {
	n := strings.TrimSpace(name)
	if n == "" {
		return "Ports", 0
	}
	// Modular ProCurve/Aruba: A1..L24
	if len(n) >= 2 && n[0] >= 'A' && n[0] <= 'Z' && isAllDigits(n[1:]) {
		v, _ := strconv.Atoi(n[1:])
		return n[:1], v
	}
	// Slash-separated: 1/1/12 -> group "1/1", num 12
	if idx := strings.LastIndexByte(n, '/'); idx > 0 && isAllDigits(n[idx+1:]) {
		v, _ := strconv.Atoi(n[idx+1:])
		return n[:idx], v
	}
	// Plain numeric: 1..52
	if isAllDigits(n) {
		v, _ := strconv.Atoi(n)
		return "Ports", v
	}
	// Fallback prefix + trailing digits
	i := len(n)
	for i > 0 && n[i-1] >= '0' && n[i-1] <= '9' {
		i--
	}
	if i < len(n) && i > 0 {
		v, _ := strconv.Atoi(n[i:])
		return n[:i], v
	}
	return "Other", 0
}

func isAllDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

func sortPorts(ports []Port) {
	for i := range ports {
		ports[i].Module, ports[i].PortNum = ParsePortGroup(ports[i].IfName)
	}
	sort.Slice(ports, func(i, j int) bool {
		a, b := ports[i], ports[j]
		if a.Module != b.Module {
			return a.Module < b.Module
		}
		if a.PortNum != b.PortNum {
			return a.PortNum < b.PortNum
		}
		return a.IfName < b.IfName
	})
}

// isPhysicalSwitchPort filters out VLAN SVIs, loopbacks, nulls, and logical management interfaces.
func isPhysicalSwitchPort(name string) bool {
	n := strings.TrimSpace(name)
	if n == "" {
		return false
	}
	nl := strings.ToLower(n)
	for _, skip := range []string{"vlan", "loopback", "lo", "null", "oobm", "mgmt", "management", "cpu", "ve", "tunnel", "inband", "stack", "trk", "lag", "po", "port-channel"} {
		if nl == skip || (strings.HasPrefix(nl, skip) && (len(nl) == len(skip) || (nl[len(skip)] >= '0' && nl[len(skip)] <= '9') || nl[len(skip)] == '_' || nl[len(skip)] == '-' || nl[len(skip)] == ' ')) {
			return false
		}
	}
	if strings.Contains(nl, "default_vlan") {
		return false
	}
	return true
}
