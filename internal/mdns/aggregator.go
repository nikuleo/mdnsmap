package mdns

import (
	"net"

	"github.com/nikuleo/mdnsmap/internal/banner"
	"github.com/nikuleo/mdnsmap/internal/model"
)

// Aggregate flattens the internal state into a ScanResult of Asset records.
// Order: service types in discovery order; within each, instances in discovery order.
func Aggregate(s *State, activeBanner bool) *model.ScanResult {
	res := &model.ScanResult{
		PTRs: s.ServiceTypes(),
	}
	instances := s.Instances()

	for _, svc := range s.ServiceTypes() {
		for _, instFQDN := range s.InstanceOrder(svc) {
			inst, ok := instances[instFQDN]
			if !ok {
				continue
			}
			asset := buildAsset(inst, s)
			banner.Enrich(asset)
			if activeBanner {
				banner.Active(asset)
			}
			res.Assets = append(res.Assets, asset)
		}
	}
	return res
}

func buildAsset(inst *instance, s *State) *model.Asset {
	short, proto := ShortName(inst.Service)
	label, mac := ParseLabelMAC(inst.Label)
	a := &model.Asset{
		ServiceType:   inst.Service,
		Short:         short,
		Proto:         proto,
		InstanceName:  inst.FQDN,
		Label:         label,
		MAC:           mac,
		Port:          inst.SRVPort,
		HasSRV:        inst.HasSRV,
		TTL:           inst.TTL,
		TXT:           copyStrMap(inst.TXT),
		TXTOrder:      append([]string(nil), inst.TXTOrder...),
		RawTXT:        append([]string(nil), inst.RawTXT...),
		SourceAnswers: s.RawForInstance(inst.FQDN),
	}
	if inst.HasSRV {
		a.Hostname = trimDot(inst.SRVTarget)
		if h := s.Host(inst.SRVTarget); h != nil {
			a.IPv4 = copyIPs(h.IPv4)
			a.IPv6 = copyIPs(h.IPv6)
		}
	}
	return a
}

func copyStrMap(m map[string]string) map[string]string {
	out := make(map[string]string, len(m))
	for k, v := range m {
		out[k] = v
	}
	return out
}

func copyIPs(src []net.IP) []net.IP {
	out := make([]net.IP, len(src))
	for i, ip := range src {
		c := make(net.IP, len(ip))
		copy(c, ip)
		out[i] = c
	}
	return out
}

func trimDot(s string) string {
	if len(s) > 0 && s[len(s)-1] == '.' {
		return s[:len(s)-1]
	}
	return s
}
