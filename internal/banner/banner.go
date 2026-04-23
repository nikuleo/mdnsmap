package banner

import (
	"github.com/nikuleo/mdnsmap/internal/model"
)

// Enrich runs per-service-type enrichers that may rearrange the TXT order
// or surface additional metadata. The text renderer reads TXTOrder+TXT;
// enrichers only influence those fields (and Banner for active probes).
// Currently no rearranging is necessary — mDNS responses already give us
// the right fields; enrichers are wired so future service-specific logic
// (e.g. HTTP HEAD) has a clear home.
func Enrich(a *model.Asset) {
	switch a.Short {
	case "http":
		enrichHTTP(a)
	case "qdiscover":
		enrichQdiscover(a)
	case "_device-info", "device-info":
		enrichDeviceInfo(a)
	case "workstation":
		enrichWorkstation(a)
	case "smb":
		enrichSMB(a)
	default:
		enrichGeneric(a)
	}
}

// Active runs active-probe enrichers when --active-banner is set.
func Active(a *model.Asset) {
	if a.Short == "http" && a.HasSRV && len(a.IPv4) > 0 {
		activeHTTP(a)
	}
}
