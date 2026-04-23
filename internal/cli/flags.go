package cli

import (
	"errors"
	"flag"
	"fmt"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/nikuleo/mdnsmap/internal/model"
)

type Flags struct {
	CIDR         string
	Ports        string
	Iface        string
	Timeout      time.Duration
	ActiveBanner bool
	Text         bool
	JSON         bool
	YAML         bool
	IPv6         bool
}

func Register(fs *flag.FlagSet) *Flags {
	f := &Flags{}
	fs.StringVar(&f.CIDR, "cidr", "", "comma-separated CIDR list to filter discovered assets by A/AAAA (optional)")
	fs.StringVar(&f.Ports, "ports", "", "comma-separated ports/ranges to filter SRV.port (e.g. \"1-1024,445,5000,8080-8090\")")
	fs.StringVar(&f.Iface, "iface", "", "comma-separated interface names to scan (empty = auto-enumerate multicast-capable UP ifaces)")
	fs.DurationVar(&f.Timeout, "timeout", 5*time.Second, "total scan deadline")
	fs.BoolVar(&f.ActiveBanner, "active-banner", false, "enable lightweight active banner enrichment (HTTP HEAD for _http._tcp)")
	fs.BoolVar(&f.Text, "text", false, "emit text output matching PRD example (default when no format flag given)")
	fs.BoolVar(&f.JSON, "json", false, "emit JSON output")
	fs.BoolVar(&f.YAML, "yaml", false, "emit YAML output")
	fs.BoolVar(&f.IPv6, "ipv6", false, "also join IPv6 mDNS multicast group ff02::fb")
	return f
}

func (f *Flags) Build() (*model.Config, error) {
	cfg := &model.Config{
		Timeout:      f.Timeout,
		ActiveBanner: f.ActiveBanner,
		IPv6:         f.IPv6,
	}
	if f.CIDR != "" {
		for _, raw := range splitCSV(f.CIDR) {
			p, err := netip.ParsePrefix(raw)
			if err != nil {
				return nil, fmt.Errorf("invalid --cidr %q: %w", raw, err)
			}
			cfg.CIDRs = append(cfg.CIDRs, p)
		}
	}
	if f.Ports != "" {
		ranges, err := ParsePortRanges(f.Ports)
		if err != nil {
			return nil, err
		}
		cfg.PortRanges = ranges
	}
	if f.Iface != "" {
		cfg.Ifaces = splitCSV(f.Iface)
	}
	if cfg.Timeout <= 0 {
		return nil, errors.New("--timeout must be > 0")
	}
	fmtCount := 0
	for _, b := range []bool{f.Text, f.JSON, f.YAML} {
		if b {
			fmtCount++
		}
	}
	if fmtCount > 1 {
		return nil, errors.New("only one of --text/--json/--yaml may be set")
	}
	switch {
	case f.JSON:
		cfg.Format = "json"
	case f.YAML:
		cfg.Format = "yaml"
	default:
		cfg.Format = "text"
	}
	return cfg, nil
}

func splitCSV(s string) []string {
	parts := strings.Split(s, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		p = strings.TrimSpace(p)
		if p != "" {
			out = append(out, p)
		}
	}
	return out
}

func ParsePortRanges(s string) ([]model.PortRange, error) {
	parts := splitCSV(s)
	if len(parts) == 0 {
		return nil, fmt.Errorf("empty port spec")
	}
	out := make([]model.PortRange, 0, len(parts))
	for _, p := range parts {
		if strings.Contains(p, "-") {
			lohi := strings.SplitN(p, "-", 2)
			lo, err := parsePort(lohi[0])
			if err != nil {
				return nil, fmt.Errorf("invalid port range %q: %w", p, err)
			}
			hi, err := parsePort(lohi[1])
			if err != nil {
				return nil, fmt.Errorf("invalid port range %q: %w", p, err)
			}
			if hi < lo {
				return nil, fmt.Errorf("invalid port range %q: hi < lo", p)
			}
			out = append(out, model.PortRange{Min: lo, Max: hi})
		} else {
			v, err := parsePort(p)
			if err != nil {
				return nil, fmt.Errorf("invalid port %q: %w", p, err)
			}
			out = append(out, model.PortRange{Min: v, Max: v})
		}
	}
	return out, nil
}

func parsePort(s string) (uint16, error) {
	s = strings.TrimSpace(s)
	v, err := strconv.ParseUint(s, 10, 16)
	if err != nil {
		return 0, err
	}
	if v == 0 {
		return 0, fmt.Errorf("port cannot be 0")
	}
	return uint16(v), nil
}
