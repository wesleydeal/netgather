package web

import (
	"context"
	"sort"

	"github.com/wesleydeal/netgather/internal/network"
)

func (s *Server) SetNetworkPoller(p *network.Poller, ctx context.Context) {
	s.netPoller = p
	if ctx != nil {
		s.pollCtx = ctx
	}
}

func (s *Server) bgCtx() context.Context {
	if s.pollCtx != nil {
		return s.pollCtx
	}
	return context.Background()
}

func (s *Server) configuredProfileNames() (snmp, sz []string) {
	for k := range s.cfg.SNMPProfiles {
		snmp = append(snmp, k)
	}
	for k := range s.cfg.SmartZoneProfiles {
		sz = append(sz, k)
	}
	sort.Strings(snmp)
	sort.Strings(sz)
	return snmp, sz
}
