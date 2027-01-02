package network

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/wesleydeal/netgather/internal/config"
	"github.com/wesleydeal/netgather/internal/ingest"
)

// PollSmartZone queries a Ruckus SmartZone 100 (5.2.x) via its read-only Public REST API.
func PollSmartZone(ctx context.Context, dev Device, prof config.SmartZoneProfile, timeout time.Duration) (*SmartZonePollResult, error) {
	port := dev.Port
	if port <= 0 {
		port = 8443
	}
	ver := strings.TrimSpace(prof.APIVersion)
	if ver == "" {
		ver = "v9_1"
	}
	baseURL := fmt.Sprintf("https://%s:%d/wsg/api/public/%s", dev.Host, port, ver)

	tr := &http.Transport{
		TLSClientConfig: &tls.Config{
			InsecureSkipVerify: prof.InsecureSkipVerify, //nolint:gosec // explicit opt-in for self-signed SZ-100 cert
		},
	}
	client := &http.Client{
		Transport: tr,
		Timeout:   timeout,
	}

	// 1. Obtain serviceTicket (SZ 5.2+ uses POST /serviceTicket; /session sets a JSESSIONID cookie).
	loginBody, _ := json.Marshal(map[string]string{
		"username": prof.User,
		"password": prof.Pass,
	})
	loginReq, err := http.NewRequestWithContext(ctx, http.MethodPost, baseURL+"/serviceTicket", bytes.NewReader(loginBody))
	if err != nil {
		return nil, err
	}
	loginReq.Header.Set("Content-Type", "application/json;charset=UTF-8")
	loginResp, err := client.Do(loginReq)
	if err != nil {
		return nil, fmt.Errorf("smartzone login: %w", err)
	}
	bodyBytes, _ := io.ReadAll(io.LimitReader(loginResp.Body, 1<<20))
	_ = loginResp.Body.Close()
	if loginResp.StatusCode < 200 || loginResp.StatusCode >= 300 {
		return nil, fmt.Errorf("smartzone login HTTP %d", loginResp.StatusCode)
	}
	var loginRes struct {
		ServiceTicket     string `json:"serviceTicket"`
		ControllerVersion string `json:"controllerVersion"`
	}
	if err := json.Unmarshal(bodyBytes, &loginRes); err != nil || loginRes.ServiceTicket == "" {
		return nil, fmt.Errorf("smartzone login missing serviceTicket")
	}
	ticket := loginRes.ServiceTicket
	defer func() {
		// Always log out so we don't exhaust SZ-100 session slots.
		logoutCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		u := baseURL + "/serviceTicket?serviceTicket=" + url.QueryEscape(ticket)
		if req, err := http.NewRequestWithContext(logoutCtx, http.MethodDelete, u, nil); err == nil {
			if resp, err := client.Do(req); err == nil {
				_, _ = io.Copy(io.Discard, resp.Body)
				_ = resp.Body.Close()
			}
		}
	}()

	res := &SmartZonePollResult{
		Model:    "Ruckus SmartZone 100",
		Firmware: loginRes.ControllerVersion,
	}
	if dev.ModelHint != "" {
		res.Model = dev.ModelHint
	}

	now := time.Now().UTC().Format(time.RFC3339)

	// 2. Paginate AP inventory via POST /query/ap (SZ 5.2) with fallback to GET /aps.
	aps, err := fetchSmartZoneAPs(ctx, client, baseURL, ticket, now)
	if err != nil {
		return nil, fmt.Errorf("smartzone AP query: %w", err)
	}
	res.APs = aps

	apNameByMAC := make(map[string]string, len(aps))
	for _, ap := range aps {
		apNameByMAC[ap.APMAC] = ap.Name
	}

	// 3. Paginate active wireless clients via POST /query/client.
	clients, err := fetchSmartZoneClients(ctx, client, baseURL, ticket, apNameByMAC, now)
	if err != nil {
		return nil, fmt.Errorf("smartzone client query: %w", err)
	}
	res.Sightings = clients

	// Recompute client counts per AP from sightings if API omitted them.
	countsByAP := make(map[string]int)
	for _, s := range res.Sightings {
		if s.APMAC != "" {
			countsByAP[s.APMAC]++
		}
	}
	for i := range res.APs {
		if c := countsByAP[res.APs[i].APMAC]; c > 0 {
			res.APs[i].ClientCount = c
		}
	}
	return res, nil
}

func szPostJSON(ctx context.Context, client *http.Client, endpoint, ticket string, payload any) ([]byte, int, error) {
	b, _ := json.Marshal(payload)
	u := endpoint + "?serviceTicket=" + url.QueryEscape(ticket)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u, bytes.NewReader(b))
	if err != nil {
		return nil, 0, err
	}
	req.Header.Set("Content-Type", "application/json;charset=UTF-8")
	resp, err := client.Do(req)
	if err != nil {
		return nil, 0, err
	}
	defer func() { _ = resp.Body.Close() }()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	return data, resp.StatusCode, err
}

func fetchSmartZoneAPs(ctx context.Context, client *http.Client, baseURL, ticket, now string) ([]AP, error) {
	const pageSize = 500
	var out []AP
	seen := make(map[string]bool)

	for page := 1; page <= 20; page++ {
		body, code, err := szPostJSON(ctx, client, baseURL+"/query/ap", ticket, map[string]any{
			"page":  page,
			"limit": pageSize,
		})
		if err != nil {
			return nil, err
		}
		if code == http.StatusNotFound && page == 1 {
			// Fallback to /aps/query (some API versions expose /aps/query instead of /query/ap).
			body, code, err = szPostJSON(ctx, client, baseURL+"/aps/query", ticket, map[string]any{
				"page":  page,
				"limit": pageSize,
			})
			if err != nil {
				return nil, err
			}
		}
		if code < 200 || code >= 300 {
			return nil, fmt.Errorf("HTTP %d", code)
		}
		var resp struct {
			TotalCount int              `json:"totalCount"`
			HasMore    bool             `json:"hasMore"`
			List       []map[string]any `json:"list"`
		}
		if err := json.Unmarshal(body, &resp); err != nil {
			return nil, err
		}
		for _, item := range resp.List {
			mac := ingest.NormalizeMAC(firstStr(item, "apMac", "mac", "apMAC"))
			if mac == "" || seen[mac] {
				continue
			}
			seen[mac] = true
			out = append(out, AP{
				APMAC:       mac,
				Name:        firstStr(item, "deviceName", "name", "apName"),
				Model:       firstStr(item, "model", "apModel"),
				Serial:      firstStr(item, "serial", "serialNumber"),
				IP:          firstStr(item, "ip", "ipAddress", "ipv4Address"),
				ZoneName:    firstStr(item, "zoneName", "zone"),
				APGroup:     firstStr(item, "apGroupName", "apGroup"),
				Status:      firstStr(item, "status", "connectionStatus"),
				Firmware:    firstStr(item, "firmwareVersion", "fwVersion"),
				ClientCount: firstInt(item, "numClients", "clientCount"),
				UpdatedAt:   now,
			})
		}
		if !resp.HasMore && len(resp.List) < pageSize {
			break
		}
		if resp.TotalCount > 0 && len(out) >= resp.TotalCount {
			break
		}
	}
	return out, nil
}

func fetchSmartZoneClients(ctx context.Context, client *http.Client, baseURL, ticket string, apNameByMAC map[string]string, now string) ([]MACSighting, error) {
	const pageSize = 500
	var out []MACSighting
	seen := make(map[string]bool)

	for page := 1; page <= 40; page++ {
		body, code, err := szPostJSON(ctx, client, baseURL+"/query/client", ticket, map[string]any{
			"page":  page,
			"limit": pageSize,
		})
		if err != nil {
			return nil, err
		}
		if code == http.StatusNotFound && page == 1 {
			body, code, err = szPostJSON(ctx, client, baseURL+"/clients/query", ticket, map[string]any{
				"page":  page,
				"limit": pageSize,
			})
			if err != nil {
				return nil, err
			}
		}
		if code < 200 || code >= 300 {
			return nil, fmt.Errorf("HTTP %d", code)
		}
		var resp struct {
			TotalCount int              `json:"totalCount"`
			HasMore    bool             `json:"hasMore"`
			List       []map[string]any `json:"list"`
		}
		if err := json.Unmarshal(body, &resp); err != nil {
			return nil, err
		}
		for _, item := range resp.List {
			mac := ingest.NormalizeMAC(firstStr(item, "clientMac", "mac"))
			if mac == "" {
				continue
			}
			apMAC := ingest.NormalizeMAC(firstStr(item, "apMac", "apMAC"))
			apName := firstStr(item, "apName", "deviceName")
			if apName == "" {
				apName = apNameByMAC[apMAC]
			}
			if apName == "" {
				apName = apMAC
			}
			key := mac + "|" + apName
			if seen[key] {
				continue
			}
			seen[key] = true
			out = append(out, MACSighting{
				MAC:         mac,
				SourceKind:  "wireless",
				PortName:    apName,
				VLANID:      firstInt(item, "vlan", "vlanId"),
				APMAC:       apMAC,
				SSID:        firstStr(item, "ssid", "wlanName"),
				Radio:       firstStr(item, "radioType", "radio"),
				RSSI:        firstInt(item, "rssi", "signal"),
				IP:          firstStr(item, "ipAddress", "ip", "ipv4Address"),
				Hostname:    firstStr(item, "hostname", "hostName"),
				FirstSeenAt: now,
				LastSeenAt:  now,
			})
		}
		if !resp.HasMore && len(resp.List) < pageSize {
			break
		}
		if resp.TotalCount > 0 && len(out) >= resp.TotalCount {
			break
		}
	}
	return out, nil
}

func firstStr(m map[string]any, keys ...string) string {
	for _, k := range keys {
		if v, ok := m[k]; ok && v != nil {
			if s, ok := v.(string); ok {
				s = strings.TrimSpace(s)
				if s != "" {
					return s
				}
			}
		}
	}
	return ""
}

func firstInt(m map[string]any, keys ...string) int {
	for _, k := range keys {
		if v, ok := m[k]; ok && v != nil {
			switch n := v.(type) {
			case float64:
				return int(n)
			case int:
				return n
			}
		}
	}
	return 0
}
