package auth

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"time"

	"github.com/wesleydeal/netgather/internal/config"
)

type ctxKey string

const (
	userEmailKey ctxKey = "auth_user_email"
	csrfTokenKey ctxKey = "csrf_token"
)

var (
	ErrMissingProxyProof = errors.New("missing or invalid proxy proof")
	ErrInvalidClientIP   = errors.New("missing or ambiguous forwarded client IP")
)

var rfc1918Prefixes = []netip.Prefix{
	netip.MustParsePrefix("10.0.0.0/8"),
	netip.MustParsePrefix("172.16.0.0/12"),
	netip.MustParsePrefix("192.168.0.0/16"),
}

var loopbackPrefixes = []netip.Prefix{
	netip.MustParsePrefix("127.0.0.0/8"),
	netip.MustParsePrefix("::1/128"),
}

// AdminChecker returns whether email is authorized to access the admin UI.
type AdminChecker func(ctx context.Context, email string) (bool, error)

type Authenticator struct {
	cfg     config.Config
	allowed map[string]struct{}
	checker AdminChecker
	csrfKey []byte
}

func New(cfg config.Config, checker AdminChecker) *Authenticator {
	allowed := make(map[string]struct{}, len(cfg.AllowedAdmins))
	for _, e := range cfg.AllowedAdmins {
		allowed[strings.ToLower(strings.TrimSpace(e))] = struct{}{}
	}
	var key []byte
	if cfg.ProxySecret != "" {
		mac := hmac.New(sha256.New, []byte(cfg.ProxySecret))
		mac.Write([]byte("netgather-csrf-v1"))
		key = mac.Sum(nil)
	} else {
		key = make([]byte, 32)
		_, _ = rand.Read(key)
	}
	return &Authenticator{cfg: cfg, allowed: allowed, checker: checker, csrfKey: key}
}

func UserEmail(ctx context.Context) string {
	v, _ := ctx.Value(userEmailKey).(string)
	return v
}

func CSRFToken(ctx context.Context) string {
	v, _ := ctx.Value(csrfTokenKey).(string)
	return v
}

func (a *Authenticator) computeCSRF(email string, dayBucket int64) string {
	mac := hmac.New(sha256.New, a.csrfKey)
	_, _ = fmt.Fprintf(mac, "%s|%d", strings.ToLower(strings.TrimSpace(email)), dayBucket)
	return base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}

func (a *Authenticator) validCSRF(email, supplied string, now time.Time) bool {
	if supplied == "" {
		return false
	}
	day := now.UTC().Unix() / 86400
	cur := a.computeCSRF(email, day)
	prev := a.computeCSRF(email, day-1)
	okCur := subtle.ConstantTimeCompare([]byte(supplied), []byte(cur)) == 1
	okPrev := subtle.ConstantTimeCompare([]byte(supplied), []byte(prev)) == 1
	return okCur || okPrev
}

// VerifyProxyProof performs a constant-time check against the shared per-app proxy secret.
func (a *Authenticator) VerifyProxyProof(r *http.Request) bool {
	if a.cfg.DevMode {
		return true
	}
	got := r.Header.Get(a.cfg.ProxyAuthHeader)
	if got == "" || a.cfg.ProxySecret == "" {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(got), []byte(a.cfg.ProxySecret)) == 1
}

// RequireAdmin verifies proxy proof, identity header, admin allowlist, same-origin, and CSRF on state-changing requests.
func (a *Authenticator) RequireAdmin(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var email string
		if a.cfg.DevMode {
			email = a.cfg.DevEmail
		} else {
			if !a.VerifyProxyProof(r) {
				http.Error(w, "Unauthorized", http.StatusUnauthorized)
				return
			}
			email = strings.ToLower(strings.TrimSpace(r.Header.Get(a.cfg.ProxyEmailHeader)))
			if email == "" {
				http.Error(w, "Unauthorized", http.StatusUnauthorized)
				return
			}
			if a.checker != nil {
				ok, err := a.checker(r.Context(), email)
				if err != nil {
					http.Error(w, "Internal Server Error", http.StatusInternalServerError)
					return
				}
				if !ok {
					http.Error(w, "Forbidden", http.StatusForbidden)
					return
				}
			} else if _, ok := a.allowed[email]; !ok {
				http.Error(w, "Forbidden", http.StatusForbidden)
				return
			}
		}

		now := time.Now().UTC()
		token := a.computeCSRF(email, now.Unix()/86400)

		if r.Method == http.MethodPost || r.Method == http.MethodPut || r.Method == http.MethodPatch || r.Method == http.MethodDelete {
			if !sameOriginOK(r) {
				http.Error(w, "Forbidden", http.StatusForbidden)
				return
			}
			supplied := r.Header.Get("X-CSRF-Token")
			if supplied == "" {
				if err := r.ParseForm(); err == nil {
					supplied = r.PostFormValue("csrf_token")
				}
			}
			if !a.validCSRF(email, supplied, now) {
				http.Error(w, "Invalid CSRF token", http.StatusForbidden)
				return
			}
		}

		ctx := context.WithValue(r.Context(), userEmailKey, email)
		ctx = context.WithValue(ctx, csrfTokenKey, token)
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

func sameOriginOK(r *http.Request) bool {
	if origin := strings.TrimSpace(r.Header.Get("Origin")); origin != "" {
		u, err := url.Parse(origin)
		if err != nil || u.Host == "" {
			return false
		}
		return strings.EqualFold(u.Host, r.Host)
	}
	if ref := strings.TrimSpace(r.Header.Get("Referer")); ref != "" {
		u, err := url.Parse(ref)
		if err != nil || u.Host == "" {
			return false
		}
		return strings.EqualFold(u.Host, r.Host)
	}
	return true
}

// ClientIPStrict returns the client IP using strict proxy-proof and X-Forwarded-For checks.
// In production it never falls back to X-Real-IP or RemoteAddr when proof or XFF is missing/malformed.
func (a *Authenticator) ClientIPStrict(r *http.Request) (netip.Addr, error) {
	if a.cfg.DevMode {
		addr := parseRemoteIP(r.RemoteAddr)
		if !addr.IsValid() {
			return netip.Addr{}, ErrInvalidClientIP
		}
		return addr, nil
	}

	if !a.VerifyProxyProof(r) {
		return netip.Addr{}, ErrMissingProxyProof
	}

	xffHeaders := r.Header.Values("X-Forwarded-For")
	if len(xffHeaders) != 1 {
		return netip.Addr{}, ErrInvalidClientIP
	}
	raw := strings.TrimSpace(xffHeaders[0])
	if raw == "" {
		return netip.Addr{}, ErrInvalidClientIP
	}
	parts := strings.Split(raw, ",")
	hops := a.cfg.TrustForwardedForCount
	if hops < 1 || len(parts) < hops {
		return netip.Addr{}, ErrInvalidClientIP
	}
	target := strings.TrimSpace(parts[len(parts)-hops])
	addr, err := netip.ParseAddr(target)
	if err != nil {
		return netip.Addr{}, ErrInvalidClientIP
	}
	return addr.Unmap(), nil
}

func parseRemoteIP(remoteAddr string) netip.Addr {
	host, _, err := net.SplitHostPort(remoteAddr)
	if err != nil {
		host = remoteAddr
	}
	addr, err := netip.ParseAddr(strings.TrimSpace(host))
	if err != nil {
		return netip.Addr{}
	}
	return addr.Unmap()
}

// IsRFC1918 reports whether addr is inside RFC1918 private IPv4 ranges.
// When allowLoopback is true (e.g., dev mode), 127.0.0.0/8 and ::1 are also accepted.
func IsRFC1918(addr netip.Addr, allowLoopback bool) bool {
	if !addr.IsValid() {
		return false
	}
	addr = addr.Unmap()
	for _, p := range rfc1918Prefixes {
		if p.Contains(addr) {
			return true
		}
	}
	if allowLoopback {
		for _, p := range loopbackPrefixes {
			if p.Contains(addr) {
				return true
			}
		}
	}
	return false
}
