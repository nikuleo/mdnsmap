package mdns

import (
	"net/netip"

	"github.com/nikuleo/mdnsmap/internal/model"
)

// Filter applies CIDR and port-range post-filters in place, returning a new
// ScanResult. PTRs (answers section) are preserved verbatim — they describe
// what was discovered on the link, independent of filtering.
func Filter(res *model.ScanResult, cfg *model.Config) *model.ScanResult {
	out := &model.ScanResult{PTRs: res.PTRs}
	for _, a := range res.Assets {
		if !passCIDR(a, cfg.CIDRs) {
			continue
		}
		if !passPorts(a, cfg.PortRanges) {
			continue
		}
		out.Assets = append(out.Assets, a)
	}
	return out
}

func passCIDR(a *model.Asset, prefixes []netip.Prefix) bool {
	if len(prefixes) == 0 {
		return true
	}
	for _, ip := range a.IPv4 {
		if addr, ok := netip.AddrFromSlice(ip.To4()); ok {
			for _, p := range prefixes {
				if p.Contains(addr) {
					return true
				}
			}
		}
	}
	for _, ip := range a.IPv6 {
		if ip16 := ip.To16(); ip16 != nil && ip.To4() == nil {
			if addr, ok := netip.AddrFromSlice(ip16); ok {
				for _, p := range prefixes {
					if p.Contains(addr) {
						return true
					}
				}
			}
		}
	}
	return false
}

func passPorts(a *model.Asset, ranges []model.PortRange) bool {
	if len(ranges) == 0 {
		return true
	}
	if !a.HasSRV {
		// SRV-less services (e.g. _device-info._tcp) have no port; drop when
		// port filtering is active, as documented.
		return false
	}
	for _, r := range ranges {
		if r.Contains(a.Port) {
			return true
		}
	}
	return false
}
