package model

import (
	"net"
	"net/netip"
	"time"
)

type PortRange struct {
	Min, Max uint16
}

func (r PortRange) Contains(p uint16) bool {
	return p >= r.Min && p <= r.Max
}

type Config struct {
	CIDRs        []netip.Prefix
	PortRanges   []PortRange
	Ifaces       []string
	Timeout      time.Duration
	ActiveBanner bool
	Format       string
	IPv6         bool
}

type Asset struct {
	ServiceType   string            `json:"serviceType" yaml:"serviceType"`
	Short         string            `json:"short" yaml:"short"`
	Proto         string            `json:"proto" yaml:"proto"`
	InstanceName  string            `json:"instanceName" yaml:"instanceName"`
	Label         string            `json:"label" yaml:"label"`
	MAC           string            `json:"mac,omitempty" yaml:"mac,omitempty"`
	Hostname      string            `json:"hostname" yaml:"hostname"`
	IPv4          []net.IP          `json:"ipv4" yaml:"ipv4"`
	IPv6          []net.IP          `json:"ipv6" yaml:"ipv6"`
	Port          uint16            `json:"port" yaml:"port"`
	HasSRV        bool              `json:"hasSRV" yaml:"hasSRV"`
	TTL           uint32            `json:"ttl" yaml:"ttl"`
	TXT           map[string]string `json:"txt" yaml:"txt"`
	TXTOrder      []string          `json:"txtOrder" yaml:"txtOrder"`
	RawTXT        []string          `json:"rawTxt,omitempty" yaml:"rawTxt,omitempty"`
	Banner        map[string]any    `json:"banner,omitempty" yaml:"banner,omitempty"`
	SourceAnswers []string          `json:"sourceAnswers,omitempty" yaml:"sourceAnswers,omitempty"`
}

type ScanResult struct {
	Assets []*Asset `json:"assets" yaml:"assets"`
	PTRs   []string `json:"answers_ptr" yaml:"answers_ptr"`
}

func (a *Asset) PrimaryIPv4() net.IP {
	if len(a.IPv4) == 0 {
		return nil
	}
	return a.IPv4[0]
}

func (a *Asset) PrimaryIPv6() net.IP {
	if len(a.IPv6) == 0 {
		return nil
	}
	return a.IPv6[0]
}
