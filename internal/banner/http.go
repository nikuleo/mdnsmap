package banner

import (
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"net/http"
	"strconv"
	"time"

	"github.com/nikuleo/mdnsmap/internal/model"
)

func enrichHTTP(_ *model.Asset) {
	// Passive: nothing extra — TXT `path=/` surfaces via generic rendering.
}

func activeHTTP(a *model.Asset) {
	ip := a.PrimaryIPv4()
	if ip == nil {
		return
	}
	path := a.TXT["path"]
	if path == "" {
		path = "/"
	}
	url := fmt.Sprintf("http://%s%s", net.JoinHostPort(ip.String(), strconv.Itoa(int(a.Port))), path)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodHead, url, nil)
	if err != nil {
		return
	}
	client := &http.Client{
		Timeout: 2 * time.Second,
		Transport: &http.Transport{
			DisableKeepAlives: true,
			TLSClientConfig:   &tls.Config{InsecureSkipVerify: true}, //nolint:gosec // probing
		},
	}
	resp, err := client.Do(req)
	if err != nil {
		return
	}
	defer resp.Body.Close()
	if a.Banner == nil {
		a.Banner = map[string]any{}
	}
	a.Banner["http.status"] = resp.StatusCode
	if s := resp.Header.Get("Server"); s != "" {
		a.Banner["http.server"] = s
	}
	if loc := resp.Header.Get("Location"); loc != "" {
		a.Banner["http.location"] = loc
	}
}
