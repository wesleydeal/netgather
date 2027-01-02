package config

import (
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"
)

// Config holds runtime configuration loaded from environment variables.
type Config struct {
	ListenAddr             string
	DBPath                 string
	ProxySecret            string
	ProxyAuthHeader        string
	ProxyEmailHeader       string
	AllowedAdmins          []string
	DevMode                bool
	DevEmail               string
	IngestRequireRFC1918   bool
	IngestMaxBodyBytes     int64
	IngestRateLimitPerMin  int
	BootstrapIngestToken   string
	ReadAPIToken           string
	TrustForwardedForCount int
	PruneIntervalHours     int
	RetentionAllDays       int
	RetentionDailyDays     int
	RetentionWeeklyDays    int
	NetPollIntervalMinutes int
	NetPollTimeoutSeconds  int
	NetPollConcurrency     int
	NetUplinkMACThreshold  int
	SNMPProfiles           map[string]SNMPProfile
	SmartZoneProfiles      map[string]SmartZoneProfile
	IntuneTenantID         string
	IntuneClientID         string
	IntuneClientSecret     string
	IntunePollIntervalMin  int
}

// IntuneConfigured reports whether Entra/Intune Graph credentials are present.
func (c Config) IntuneConfigured() bool {
	return c.IntuneTenantID != "" && c.IntuneClientID != "" && c.IntuneClientSecret != ""
}

// SNMPProfile holds read-only SNMP credentials loaded from environment variables.
type SNMPProfile struct {
	Version   int // 2 or 3
	Community string
	User      string
	AuthProto string // SHA, SHA256, MD5, NONE
	AuthPass  string
	PrivProto string // AES, AES256, DES, NONE
	PrivPass  string
}

// SmartZoneProfile holds read-only Ruckus SmartZone REST API credentials loaded from env.
type SmartZoneProfile struct {
	User               string
	Pass               string
	APIVersion         string
	InsecureSkipVerify bool
}

func Load() (Config, error) {
	devMode := envBool("NETGATHER_DEV_MODE", false)
	defaultListen := ":8080"
	if devMode {
		defaultListen = "127.0.0.1:8080"
	}

	cfg := Config{
		ListenAddr:             envOr("NETGATHER_LISTEN_ADDR", defaultListen),
		DBPath:                 envOr("NETGATHER_DB_PATH", "data/netgather.db"),
		ProxySecret:            os.Getenv("NETGATHER_PROXY_SECRET"),
		ProxyAuthHeader:        envOr("NETGATHER_PROXY_AUTH_HEADER", "X-Proxy-Auth"),
		ProxyEmailHeader:       envOr("NETGATHER_PROXY_EMAIL_HEADER", "X-Auth-Email"),
		AllowedAdmins:          splitLower(os.Getenv("NETGATHER_ALLOWED_ADMINS")),
		DevMode:                devMode,
		DevEmail:               strings.ToLower(strings.TrimSpace(envOr("NETGATHER_DEV_EMAIL", "admin@example.org"))),
		IngestRequireRFC1918:   envBool("NETGATHER_INGEST_RFC1918_ONLY", true),
		IngestMaxBodyBytes:     int64(envInt("NETGATHER_INGEST_MAX_BYTES", 1<<20)),
		IngestRateLimitPerMin:  envInt("NETGATHER_INGEST_RATE_PER_MIN", 30),
		BootstrapIngestToken:   strings.TrimSpace(os.Getenv("NETGATHER_BOOTSTRAP_INGEST_TOKEN")),
		ReadAPIToken:           strings.TrimSpace(os.Getenv("NETGATHER_READ_API_TOKEN")),
		TrustForwardedForCount: envInt("NETGATHER_TRUST_PROXY_HOPS", 1),
		PruneIntervalHours:     envInt("NETGATHER_PRUNE_INTERVAL_HOURS", 24),
		RetentionAllDays:       envInt("NETGATHER_RETENTION_ALL_DAYS", 7),
		RetentionDailyDays:     envInt("NETGATHER_RETENTION_DAILY_DAYS", 30),
		RetentionWeeklyDays:    envInt("NETGATHER_RETENTION_WEEKLY_DAYS", 730),
		NetPollIntervalMinutes: envInt("NETGATHER_NET_POLL_INTERVAL_MINUTES", 10),
		NetPollTimeoutSeconds:  envInt("NETGATHER_NET_POLL_TIMEOUT_SECONDS", 15),
		NetPollConcurrency:     envInt("NETGATHER_NET_POLL_CONCURRENCY", 4),
		NetUplinkMACThreshold:  envInt("NETGATHER_NET_UPLINK_MAC_THRESHOLD", 16),
		SNMPProfiles:           loadSNMPProfiles(),
		SmartZoneProfiles:      loadSmartZoneProfiles(),
		IntuneTenantID:         strings.TrimSpace(os.Getenv("NETGATHER_INTUNE_TENANT_ID")),
		IntuneClientID:         strings.TrimSpace(os.Getenv("NETGATHER_INTUNE_CLIENT_ID")),
		IntuneClientSecret:     strings.TrimSpace(os.Getenv("NETGATHER_INTUNE_CLIENT_SECRET")),
		IntunePollIntervalMin:  envInt("NETGATHER_INTUNE_POLL_INTERVAL_MINUTES", 30),
	}

	if cfg.IntunePollIntervalMin < 0 {
		return Config{}, errors.New("NETGATHER_INTUNE_POLL_INTERVAL_MINUTES must be >= 0 (0 disables background sync)")
	}

	if cfg.NetPollIntervalMinutes < 0 {
		return Config{}, errors.New("NETGATHER_NET_POLL_INTERVAL_MINUTES must be >= 0 (0 disables background polling)")
	}
	if cfg.NetPollTimeoutSeconds < 3 || cfg.NetPollTimeoutSeconds > 120 {
		return Config{}, errors.New("NETGATHER_NET_POLL_TIMEOUT_SECONDS must be between 3 and 120")
	}
	if cfg.NetPollConcurrency < 1 || cfg.NetPollConcurrency > 16 {
		return Config{}, errors.New("NETGATHER_NET_POLL_CONCURRENCY must be between 1 and 16")
	}
	if cfg.NetUplinkMACThreshold < 2 {
		return Config{}, errors.New("NETGATHER_NET_UPLINK_MAC_THRESHOLD must be at least 2")
	}

	if cfg.IngestMaxBodyBytes < 1024 {
		return Config{}, errors.New("NETGATHER_INGEST_MAX_BYTES must be at least 1024")
	}
	if cfg.IngestRateLimitPerMin < 1 {
		return Config{}, errors.New("NETGATHER_INGEST_RATE_PER_MIN must be at least 1")
	}
	if cfg.TrustForwardedForCount < 1 || cfg.TrustForwardedForCount > 10 {
		return Config{}, errors.New("NETGATHER_TRUST_PROXY_HOPS must be between 1 and 10")
	}
	if cfg.PruneIntervalHours < 1 {
		return Config{}, errors.New("NETGATHER_PRUNE_INTERVAL_HOURS must be at least 1")
	}
	if cfg.BootstrapIngestToken != "" && len(cfg.BootstrapIngestToken) < 24 {
		return Config{}, errors.New("NETGATHER_BOOTSTRAP_INGEST_TOKEN must be at least 24 characters")
	}
	if cfg.ReadAPIToken != "" && len(cfg.ReadAPIToken) < 24 {
		return Config{}, errors.New("NETGATHER_READ_API_TOKEN must be at least 24 characters")
	}
	if !cfg.DevMode {
		if cfg.ProxySecret == "" {
			return Config{}, errors.New("NETGATHER_PROXY_SECRET is required unless NETGATHER_DEV_MODE=true")
		}
		if len(cfg.AllowedAdmins) == 0 {
			return Config{}, errors.New("NETGATHER_ALLOWED_ADMINS is required unless NETGATHER_DEV_MODE=true")
		}
	}
	if cfg.RetentionAllDays < 1 || cfg.RetentionDailyDays < cfg.RetentionAllDays || cfg.RetentionWeeklyDays < cfg.RetentionDailyDays {
		return Config{}, fmt.Errorf("invalid retention thresholds: all=%d daily=%d weekly=%d", cfg.RetentionAllDays, cfg.RetentionDailyDays, cfg.RetentionWeeklyDays)
	}
	return cfg, nil
}

func envOr(key, fallback string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return fallback
}

func envBool(key string, fallback bool) bool {
	v := strings.TrimSpace(os.Getenv(key))
	if v == "" {
		return fallback
	}
	b, err := strconv.ParseBool(v)
	if err != nil {
		return fallback
	}
	return b
}

func envInt(key string, fallback int) int {
	v := strings.TrimSpace(os.Getenv(key))
	if v == "" {
		return fallback
	}
	n, err := strconv.Atoi(v)
	if err != nil {
		return fallback
	}
	return n
}

func splitLower(s string) []string {
	var out []string
	for _, part := range strings.Split(s, ",") {
		p := strings.ToLower(strings.TrimSpace(part))
		if p != "" {
			out = append(out, p)
		}
	}
	return out
}

func loadSNMPProfiles() map[string]SNMPProfile {
	out := make(map[string]SNMPProfile)
	if p, ok := readSNMPPrefix("NETGATHER_SNMP_"); ok {
		out["default"] = p
	}
	names := make(map[string]string) // lower -> upper
	const pfx = "NETGATHER_SNMP_PROFILE_"
	for _, kv := range os.Environ() {
		k, _, ok := strings.Cut(kv, "=")
		if !ok || !strings.HasPrefix(k, pfx) {
			continue
		}
		rest := strings.TrimPrefix(k, pfx)
		for _, suffix := range []string{"_VERSION", "_COMMUNITY", "_USER", "_AUTH_PROTO", "_AUTH_PASS", "_PRIV_PROTO", "_PRIV_PASS"} {
			if strings.HasSuffix(rest, suffix) {
				raw := strings.TrimSuffix(rest, suffix)
				if raw != "" {
					names[strings.ToLower(raw)] = raw
				}
				break
			}
		}
	}
	for lower, upper := range names {
		if p, ok := readSNMPPrefix(pfx + upper + "_"); ok {
			out[lower] = p
		}
	}
	return out
}

func readSNMPPrefix(prefix string) (SNMPProfile, bool) {
	p := SNMPProfile{
		Version:   envInt(prefix+"VERSION", 3),
		Community: os.Getenv(prefix + "COMMUNITY"),
		User:      strings.TrimSpace(os.Getenv(prefix + "USER")),
		AuthProto: strings.ToUpper(envOr(prefix+"AUTH_PROTO", "SHA")),
		AuthPass:  os.Getenv(prefix + "AUTH_PASS"),
		PrivProto: strings.ToUpper(envOr(prefix+"PRIV_PROTO", "AES")),
		PrivPass:  os.Getenv(prefix + "PRIV_PASS"),
	}
	if p.Version == 2 {
		if p.Community == "" {
			return SNMPProfile{}, false
		}
		return p, true
	}
	if p.User == "" {
		return SNMPProfile{}, false
	}
	return p, true
}

func loadSmartZoneProfiles() map[string]SmartZoneProfile {
	out := make(map[string]SmartZoneProfile)
	if p, ok := readSZPrefix("NETGATHER_SZ_"); ok {
		out["default"] = p
	}
	names := make(map[string]string)
	const pfx = "NETGATHER_SZ_PROFILE_"
	for _, kv := range os.Environ() {
		k, _, ok := strings.Cut(kv, "=")
		if !ok || !strings.HasPrefix(k, pfx) {
			continue
		}
		rest := strings.TrimPrefix(k, pfx)
		for _, suffix := range []string{"_USER", "_PASS", "_API_VERSION", "_INSECURE_SKIP_VERIFY"} {
			if strings.HasSuffix(rest, suffix) {
				raw := strings.TrimSuffix(rest, suffix)
				if raw != "" {
					names[strings.ToLower(raw)] = raw
				}
				break
			}
		}
	}
	for lower, upper := range names {
		if p, ok := readSZPrefix(pfx + upper + "_"); ok {
			out[lower] = p
		}
	}
	return out
}

func readSZPrefix(prefix string) (SmartZoneProfile, bool) {
	p := SmartZoneProfile{
		User:               strings.TrimSpace(os.Getenv(prefix + "USER")),
		Pass:               os.Getenv(prefix + "PASS"),
		APIVersion:         envOr(prefix+"API_VERSION", "v9_1"),
		InsecureSkipVerify: envBool(prefix+"INSECURE_SKIP_VERIFY", false),
	}
	if p.User == "" || p.Pass == "" {
		return SmartZoneProfile{}, false
	}
	return p, true
}
