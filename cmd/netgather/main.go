package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/wesleydeal/netgather/internal/config"
	"github.com/wesleydeal/netgather/internal/db"
	"github.com/wesleydeal/netgather/internal/ingest"
	"github.com/wesleydeal/netgather/internal/intune"
	"github.com/wesleydeal/netgather/internal/network"
	"github.com/wesleydeal/netgather/internal/seed"
	"github.com/wesleydeal/netgather/internal/web"
)

func main() {
	seedFlag := flag.Bool("seed", false, "Seed database with synthetic sample devices if empty (dev use only)")
	probeFlag := flag.String("probe-network", "", "Dry-run poll a single host (requires -probe-kind=switch|smartzone)")
	probeKind := flag.String("probe-kind", "switch", "Device kind for -probe-network: switch or smartzone")
	probePort := flag.Int("probe-port", 0, "Optional port override for -probe-network (0 = default 161/8443)")
	probeProfile := flag.String("probe-profile", "default", "Credential profile name from env for -probe-network")
	flag.Parse()

	logger := slog.New(slog.NewTextHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelInfo}))

	cfg, err := config.Load()
	if err != nil {
		logger.Error("invalid configuration", "err", err)
		os.Exit(1)
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	if *probeFlag != "" {
		out, err := network.Probe(ctx, cfg, *probeKind, *probeFlag, *probePort, *probeProfile)
		if err != nil {
			logger.Error("network probe failed", "err", err)
			os.Exit(1)
		}
		fmt.Println(out)
		return
	}

	sqldb, err := db.Open(ctx, cfg.DBPath)
	if err != nil {
		logger.Error("open database", "err", err)
		os.Exit(1)
	}
	defer func() { _ = sqldb.Close() }()

	ingestSvc := ingest.NewService(sqldb)
	if err := ingestSvc.EnsureBootstrapAdmins(ctx, cfg.AllowedAdmins); err != nil {
		logger.Error("bootstrap admin users", "err", err)
		os.Exit(1)
	}
	if err := ingestSvc.EnsureBootstrapToken(ctx, cfg.BootstrapIngestToken); err != nil {
		logger.Error("bootstrap ingest token", "err", err)
		os.Exit(1)
	}
	if err := ingestSvc.EnsureUserAliases(ctx); err != nil {
		logger.Error("backfill canonical user aliases", "err", err)
		os.Exit(1)
	}

	if *seedFlag {
		if err := seed.SeedSynthetic(ctx, sqldb, ingestSvc); err != nil {
			logger.Error("seed synthetic data", "err", err)
			os.Exit(1)
		}
		logger.Info("synthetic seed check complete")
	}

	// Periodic tiered retention pruner.
	policy := ingest.RetentionPolicy{
		AllDays:    cfg.RetentionAllDays,
		DailyDays:  cfg.RetentionDailyDays,
		WeeklyDays: cfg.RetentionWeeklyDays,
	}
	go func() {
		ticker := time.NewTicker(time.Duration(cfg.PruneIntervalHours) * time.Hour)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				deleted, err := ingest.Prune(ctx, sqldb, policy, time.Now().UTC())
				if err != nil {
					logger.Error("retention prune failed", "err", err)
				} else if deleted > 0 {
					logger.Info("retention prune completed", "deleted_rows", deleted)
				}
			}
		}
	}()

	netStore := network.NewStore(sqldb)
	netPoller := network.NewPoller(cfg, netStore, logger)
	go netPoller.Start(ctx)

	intunePoller := intune.NewPoller(cfg, sqldb, logger)
	go intunePoller.Start(ctx)

	webSrv, err := web.NewServer(cfg, sqldb, ingestSvc, logger)
	if err != nil {
		logger.Error("initialize web server", "err", err)
		os.Exit(1)
	}
	webSrv.SetNetworkPoller(netPoller, ctx)
	webSrv.SetIntunePoller(intunePoller, ctx)

	srv := &http.Server{
		Addr:              cfg.ListenAddr,
		Handler:           webSrv.Handler(),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       60 * time.Second,
	}

	go func() {
		logger.Info("netgather listening", "addr", cfg.ListenAddr, "dev_mode", cfg.DevMode, "db", cfg.DBPath)
		if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			logger.Error("http server error", "err", err)
			os.Exit(1)
		}
	}()

	<-ctx.Done()
	logger.Info("shutting down gracefully")
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := srv.Shutdown(shutdownCtx); err != nil {
		logger.Error("shutdown error", "err", err)
	}
}
