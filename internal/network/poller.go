package network

import (
	"context"
	"fmt"
	"log/slog"
	"sync"
	"time"

	"github.com/wesleydeal/netgather/internal/config"
)

// Poller coordinates background and manual polling of switches and SmartZone controllers.
type Poller struct {
	cfg    config.Config
	store  *Store
	logger *slog.Logger

	mu      sync.Mutex
	running bool
}

func NewPoller(cfg config.Config, store *Store, logger *slog.Logger) *Poller {
	return &Poller{
		cfg:    cfg,
		store:  store,
		logger: logger,
	}
}

func (p *Poller) Store() *Store {
	return p.store
}

// Start runs the periodic polling loop until ctx is canceled.
func (p *Poller) Start(ctx context.Context) {
	if p.cfg.NetPollIntervalMinutes <= 0 {
		p.logger.Info("network polling disabled")
		return
	}
	interval := time.Duration(p.cfg.NetPollIntervalMinutes) * time.Minute
	p.logger.Info("network poller started", "interval", interval.String(), "concurrency", p.cfg.NetPollConcurrency)

	// Run an initial pass shortly after boot so restarts refresh quickly without blocking startup.
	timer := time.NewTimer(15 * time.Second)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return
	case <-timer.C:
		p.PollAll(ctx)
	}

	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			p.PollAll(ctx)
		}
	}
}

// TriggerAsync starts a non-blocking poll pass if one isn't already running.
func (p *Poller) TriggerAsync(parentCtx context.Context) bool {
	p.mu.Lock()
	if p.running {
		p.mu.Unlock()
		return false
	}
	p.mu.Unlock()

	go func() {
		p.PollAll(parentCtx)
	}()
	return true
}

// PollAll polls every enabled network device using a bounded worker pool.
func (p *Poller) PollAll(ctx context.Context) {
	p.mu.Lock()
	if p.running {
		p.mu.Unlock()
		return
	}
	p.running = true
	p.mu.Unlock()
	defer func() {
		p.mu.Lock()
		p.running = false
		p.mu.Unlock()
	}()

	devices, err := p.store.ListDevices(ctx)
	if err != nil {
		p.logger.Error("list network devices", "err", err)
		return
	}
	var enabled []Device
	for _, d := range devices {
		if d.Enabled {
			enabled = append(enabled, d)
		}
	}
	if len(enabled) == 0 {
		return
	}

	sem := make(chan struct{}, p.cfg.NetPollConcurrency)
	var wg sync.WaitGroup
	for _, dev := range enabled {
		if ctx.Err() != nil {
			break
		}
		wg.Add(1)
		sem <- struct{}{}
		go func(d Device) {
			defer wg.Done()
			defer func() { <-sem }()
			if err := p.PollOne(ctx, d); err != nil {
				p.logger.Warn("network poll failed", "device", d.DisplayName(), "host", d.Host, "kind", d.Kind, "err", err)
			} else {
				p.logger.Info("network poll ok", "device", d.DisplayName(), "host", d.Host, "kind", d.Kind)
			}
		}(dev)
	}
	wg.Wait()
}

// PollOne polls a single device and persists the result or error.
func (p *Poller) PollOne(ctx context.Context, dev Device) error {
	timeout := time.Duration(p.cfg.NetPollTimeoutSeconds) * time.Second
	devCtx, cancel := context.WithTimeout(ctx, timeout*4)
	defer cancel()

	switch dev.Kind {
	case KindSwitch:
		prof, ok := p.cfg.SNMPProfiles[dev.Profile]
		if !ok {
			err := fmt.Errorf("SNMP profile %q not configured in environment", dev.Profile)
			p.store.RecordPollError(ctx, dev.ID, err.Error())
			return err
		}
		res, err := PollSwitch(devCtx, dev, prof, timeout, p.cfg.NetUplinkMACThreshold)
		if err != nil {
			p.store.RecordPollError(ctx, dev.ID, err.Error())
			return err
		}
		return p.store.SaveSwitchResult(ctx, dev.ID, res)

	case KindSmartZone:
		prof, ok := p.cfg.SmartZoneProfiles[dev.Profile]
		if !ok {
			err := fmt.Errorf("SmartZone profile %q not configured in environment", dev.Profile)
			p.store.RecordPollError(ctx, dev.ID, err.Error())
			return err
		}
		res, err := PollSmartZone(devCtx, dev, prof, timeout)
		if err != nil {
			p.store.RecordPollError(ctx, dev.ID, err.Error())
			return err
		}
		return p.store.SaveSmartZoneResult(ctx, dev.ID, res)

	default:
		return fmt.Errorf("unsupported network device kind %q", dev.Kind)
	}
}

// IsRunning reports whether a poll pass is currently in flight.
func (p *Poller) IsRunning() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.running
}

// Probe tests connectivity and prints summary output without writing to SQLite.
func Probe(ctx context.Context, cfg config.Config, kind, host string, port int, profile string) (string, error) {
	if profile == "" {
		profile = "default"
	}
	timeout := time.Duration(cfg.NetPollTimeoutSeconds) * time.Second
	dev := Device{Host: host, Kind: kind, Port: port, Profile: profile}
	switch kind {
	case KindSwitch:
		prof, ok := cfg.SNMPProfiles[profile]
		if !ok {
			return "", fmt.Errorf("SNMP profile %q not configured in environment", profile)
		}
		res, err := PollSwitch(ctx, dev, prof, timeout, cfg.NetUplinkMACThreshold)
		if err != nil {
			return "", err
		}
		up, uplinks := 0, 0
		for _, pt := range res.Ports {
			if pt.LinkUp {
				up++
			}
			if pt.IsUplink {
				uplinks++
			}
		}
		return fmt.Sprintf("switch ok: sysName=%q model=%q fw=%q uptime=%ds ports=%d (%d up, %d uplinks) mac_entries=%d",
			res.SysName, res.Model, res.Firmware, res.UptimeSeconds, len(res.Ports), up, uplinks, len(res.Sightings)), nil

	case KindSmartZone:
		prof, ok := cfg.SmartZoneProfiles[profile]
		if !ok {
			return "", fmt.Errorf("SmartZone profile %q not configured in environment", profile)
		}
		res, err := PollSmartZone(ctx, dev, prof, timeout)
		if err != nil {
			return "", err
		}
		return fmt.Sprintf("smartzone ok: model=%q fw=%q aps=%d clients=%d",
			res.Model, res.Firmware, len(res.APs), len(res.Sightings)), nil

	default:
		return "", fmt.Errorf("unknown kind %q (expected switch or smartzone)", kind)
	}
}
