package control

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"
)

// Only a host administrator may set the destination. Its URL is never
// accepted via HTTP, reflected to browsers, or stored in the registry.
func alertHook() string {
	target := os.Getenv("HOMETOWER_ALERT_WEBHOOK")
	u, err := url.Parse(target)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.Fragment != "" {
		return ""
	}
	return target
}

var hookSlots = make(chan struct{}, 4)
var hookClient = &http.Client{Timeout: 4 * time.Second,
	Transport:     &http.Transport{DisableKeepAlives: true, DisableCompression: true, MaxResponseHeaderBytes: 16384},
	CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
}

func alertBody(code string, e AlertEvent) []byte {
	// Strip mount points and service names. Never send raw remote data.
	kind, _, _ := strings.Cut(e.Key, ":")
	data, _ := json.Marshal(map[string]any{"device": code, "id": e.ID, "time": e.At, "metric": kind, "level": e.Level, "raised": e.Raised})
	return data
}

// Best-effort delivery does not hold up the inspection or block emergency stop.
func sendAlert(code string, e AlertEvent) {
	target := alertHook()
	if target == "" {
		return
	}
	select {
	case hookSlots <- struct{}{}:
	default:
		return
	}
	go func() {
		defer func() { <-hookSlots }()
		deliverAlert(hookClient, target, code, e)
	}()
}

func deliverAlert(client *http.Client, target, code string, e AlertEvent) {
	res, err := client.Post(target, "application/json", bytes.NewReader(alertBody(code, e)))
	if err == nil {
		res.Body.Close()
	}
}
