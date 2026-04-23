package output

import (
	"fmt"
	"io"
	"sort"
	"strings"

	"github.com/nikuleo/mdnsmap/internal/model"
)

// Text renders a ScanResult in the PRD example format.
// Grouping: one "services: ... answers:" block per distinct host. When more
// than one host responded, each block is prefixed by "== {IP} ==".
func Text(w io.Writer, res *model.ScanResult) error {
	groups, order := groupByHost(res.Assets)
	if len(order) == 0 {
		_, err := fmt.Fprintln(w, "no assets found")
		return err
	}
	for i, key := range order {
		if i > 0 {
			if _, err := fmt.Fprintln(w); err != nil {
				return err
			}
		}
		if len(order) > 1 {
			if _, err := fmt.Fprintf(w, "== %s ==\n", displayIP(groups[key])); err != nil {
				return err
			}
		}
		if err := renderHost(w, groups[key], res.PTRs); err != nil {
			return err
		}
	}
	return nil
}

type hostKey struct {
	hostname string
	ipv4     string
}

func groupByHost(assets []*model.Asset) (map[hostKey][]*model.Asset, []hostKey) {
	groups := map[hostKey][]*model.Asset{}
	var order []hostKey
	for _, a := range assets {
		k := hostKey{hostname: strings.ToLower(a.Hostname)}
		if ip := a.PrimaryIPv4(); ip != nil {
			k.ipv4 = ip.String()
		}
		if _, ok := groups[k]; !ok {
			order = append(order, k)
		}
		groups[k] = append(groups[k], a)
	}
	sort.SliceStable(order, func(i, j int) bool {
		return order[i].ipv4 < order[j].ipv4
	})
	return groups, order
}

func displayIP(assets []*model.Asset) string {
	for _, a := range assets {
		if ip := a.PrimaryIPv4(); ip != nil {
			return ip.String()
		}
	}
	for _, a := range assets {
		if ip := a.PrimaryIPv6(); ip != nil {
			return ip.String()
		}
	}
	return "unknown"
}

func renderHost(w io.Writer, assets []*model.Asset, allPTRs []string) error {
	if _, err := fmt.Fprintln(w, "services:"); err != nil {
		return err
	}
	for _, a := range assets {
		if err := renderAsset(w, a); err != nil {
			return err
		}
	}
	if _, err := fmt.Fprintln(w, "answers:"); err != nil {
		return err
	}
	if _, err := fmt.Fprintln(w, "  PTR:"); err != nil {
		return err
	}
	for _, p := range allPTRs {
		if _, err := fmt.Fprintf(w, "    %s\n", trimDot(p)); err != nil {
			return err
		}
	}
	return nil
}

func renderAsset(w io.Writer, a *model.Asset) error {
	if a.HasSRV && a.Port > 0 {
		proto := a.Proto
		if proto == "" {
			proto = "tcp"
		}
		if _, err := fmt.Fprintf(w, "%d/%s %s:\n", a.Port, proto, a.Short); err != nil {
			return err
		}
	} else {
		if _, err := fmt.Fprintf(w, "%s:\n", a.Short); err != nil {
			return err
		}
	}
	nameLine := "  Name=" + a.Label
	if a.MAC != "" {
		nameLine += " [" + a.MAC + "]"
	}
	if _, err := fmt.Fprintln(w, nameLine); err != nil {
		return err
	}
	if ip := a.PrimaryIPv4(); ip != nil {
		if _, err := fmt.Fprintf(w, "  IPv4=%s\n", ip.String()); err != nil {
			return err
		}
	}
	if ip := a.PrimaryIPv6(); ip != nil {
		if _, err := fmt.Fprintf(w, "  IPv6=%s\n", ip.String()); err != nil {
			return err
		}
	}
	if a.Hostname != "" {
		if _, err := fmt.Fprintf(w, "  Hostname=%s\n", trimDot(a.Hostname)); err != nil {
			return err
		}
	}
	if a.TTL > 0 {
		if _, err := fmt.Fprintf(w, "  TTL=%d\n", a.TTL); err != nil {
			return err
		}
	}
	if err := renderTXT(w, a); err != nil {
		return err
	}
	if err := renderBanner(w, a); err != nil {
		return err
	}
	return nil
}

func renderTXT(w io.Writer, a *model.Asset) error {
	keys := a.TXTOrder
	if len(keys) == 0 {
		return nil
	}
	if len(keys) == 1 {
		k := keys[0]
		_, err := fmt.Fprintf(w, "  %s=%s\n", k, a.TXT[k])
		return err
	}
	parts := make([]string, 0, len(keys))
	for _, k := range keys {
		parts = append(parts, k+"="+a.TXT[k])
	}
	_, err := fmt.Fprintf(w, "  %s\n", strings.Join(parts, ","))
	return err
}

func renderBanner(w io.Writer, a *model.Asset) error {
	if len(a.Banner) == 0 {
		return nil
	}
	keys := make([]string, 0, len(a.Banner))
	for k := range a.Banner {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		if _, err := fmt.Fprintf(w, "  %s=%v\n", k, a.Banner[k]); err != nil {
			return err
		}
	}
	return nil
}

func trimDot(s string) string {
	if strings.HasSuffix(s, ".") {
		return s[:len(s)-1]
	}
	return s
}
