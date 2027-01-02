package web

import (
	"context"

	"github.com/wesleydeal/netgather/internal/intune"
)

func (s *Server) SetIntunePoller(p *intune.Poller, ctx context.Context) {
	s.intunePoller = p
	if s.pollCtx == nil {
		s.pollCtx = ctx
	}
}
