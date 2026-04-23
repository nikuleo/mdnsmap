package mdns

import (
	"regexp"
	"strings"

	"github.com/miekg/dns"
)

// ShortName extracts "http" from "_http._tcp.local." and "workstation" from "_workstation._tcp.local.".
// Returns (short, proto). proto is "tcp" or "udp" or "".
func ShortName(serviceFQDN string) (string, string) {
	s := strings.TrimSuffix(strings.ToLower(dns.Fqdn(serviceFQDN)), ".")
	s = strings.TrimSuffix(s, ".local")
	// expect "_svc._tcp" or "_svc._udp"
	parts := strings.Split(s, ".")
	if len(parts) < 2 {
		return strings.TrimPrefix(s, "_"), ""
	}
	svc := strings.TrimPrefix(parts[0], "_")
	proto := strings.TrimPrefix(parts[1], "_")
	if proto != "tcp" && proto != "udp" {
		return svc, ""
	}
	return svc, proto
}

var macRE = regexp.MustCompile(`^(.*) \[([0-9a-fA-F:]{17})\]$`)

// ParseLabelMAC splits "slw-nas [24:5e:be:69:a3:13]" into ("slw-nas", "24:5e:...").
// If no MAC suffix is present, returns (input, "").
func ParseLabelMAC(label string) (string, string) {
	m := macRE.FindStringSubmatch(label)
	if m == nil {
		return label, ""
	}
	return m[1], m[2]
}
