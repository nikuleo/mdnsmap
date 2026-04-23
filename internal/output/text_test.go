package output

import (
	"bytes"
	"net"
	"strings"
	"testing"

	"github.com/nikuleo/mdnsmap/internal/model"
)

// TestTextPRDExample renders a hand-constructed ScanResult that mirrors the
// PRD example and asserts the output matches byte-for-byte (apart from the
// PRD's "x.x.x.x" placeholder, which we replace with a concrete IPv4).
func TestTextPRDExample(t *testing.T) {
	ipv4 := net.ParseIP("192.168.1.42")
	ipv6 := net.ParseIP("fe80::265e:beff:fe69:a313")
	ttl := uint32(10)
	host := "slw-nas.local"
	macHost := "slw-nas.local" // same host, different instance labels

	workstation := &model.Asset{
		ServiceType:  "_workstation._tcp.local.",
		Short:        "workstation",
		Proto:        "tcp",
		InstanceName: "slw-nas [24:5e:be:69:a3:13]._workstation._tcp.local.",
		Label:        "slw-nas",
		MAC:          "24:5e:be:69:a3:13",
		Hostname:     macHost,
		IPv4:         []net.IP{ipv4},
		IPv6:         []net.IP{ipv6},
		Port:         9,
		HasSRV:       true,
		TTL:          ttl,
		TXT:          map[string]string{},
	}
	http := &model.Asset{
		ServiceType:  "_http._tcp.local.",
		Short:        "http",
		Proto:        "tcp",
		InstanceName: "slw-nas._http._tcp.local.",
		Label:        "slw-nas",
		Hostname:     host,
		IPv4:         []net.IP{ipv4},
		IPv6:         []net.IP{ipv6},
		Port:         5000,
		HasSRV:       true,
		TTL:          ttl,
		TXT:          map[string]string{"path": "/"},
		TXTOrder:     []string{"path"},
	}
	smb := &model.Asset{
		ServiceType:  "_smb._tcp.local.",
		Short:        "smb",
		Proto:        "tcp",
		InstanceName: "slw-nas._smb._tcp.local.",
		Label:        "slw-nas",
		Hostname:     host,
		IPv4:         []net.IP{ipv4},
		IPv6:         []net.IP{ipv6},
		Port:         445,
		HasSRV:       true,
		TTL:          ttl,
		TXT:          map[string]string{},
	}
	qdiscover := &model.Asset{
		ServiceType:  "_qdiscover._tcp.local.",
		Short:        "qdiscover",
		Proto:        "tcp",
		InstanceName: "slw-nas._qdiscover._tcp.local.",
		Label:        "slw-nas",
		Hostname:     host,
		IPv4:         []net.IP{ipv4},
		IPv6:         []net.IP{ipv6},
		Port:         5000,
		HasSRV:       true,
		TTL:          ttl,
		TXT: map[string]string{
			"accessType":   "https",
			"accessPort":   "86",
			"model":        "TS-X64",
			"displayModel": "TS-464C",
			"fwVer":        "5.2.9",
			"fwBuildNum":   "20260214",
		},
		TXTOrder: []string{"accessType", "accessPort", "model", "displayModel", "fwVer", "fwBuildNum"},
	}
	deviceInfo := &model.Asset{
		ServiceType:  "_device-info._tcp.local.",
		Short:        "device-info",
		Proto:        "tcp",
		InstanceName: "slw-nas(AFP)._device-info._tcp.local.",
		Label:        "slw-nas(AFP)",
		Hostname:     host,
		IPv4:         []net.IP{ipv4},
		IPv6:         []net.IP{ipv6},
		TTL:          ttl,
		HasSRV:       false,
		TXT:          map[string]string{"model": "Xserve"},
		TXTOrder:     []string{"model"},
	}
	afp := &model.Asset{
		ServiceType:  "_afpovertcp._tcp.local.",
		Short:        "afpovertcp",
		Proto:        "tcp",
		InstanceName: "slw-nas(AFP)._afpovertcp._tcp.local.",
		Label:        "slw-nas(AFP)",
		Hostname:     host,
		IPv4:         []net.IP{ipv4},
		IPv6:         []net.IP{ipv6},
		Port:         548,
		HasSRV:       true,
		TTL:          ttl,
		TXT:          map[string]string{},
	}

	res := &model.ScanResult{
		Assets: []*model.Asset{workstation, http, smb, qdiscover, deviceInfo, afp},
		PTRs: []string{
			"_workstation._tcp.local.",
			"_http._tcp.local.",
			"_smb._tcp.local.",
			"_qdiscover._tcp.local.",
			"_device-info._tcp.local.",
			"_afpovertcp._tcp.local.",
		},
	}

	want := `services:
9/tcp workstation:
  Name=slw-nas [24:5e:be:69:a3:13]
  IPv4=192.168.1.42
  IPv6=fe80::265e:beff:fe69:a313
  Hostname=slw-nas.local
  TTL=10
5000/tcp http:
  Name=slw-nas
  IPv4=192.168.1.42
  IPv6=fe80::265e:beff:fe69:a313
  Hostname=slw-nas.local
  TTL=10
  path=/
445/tcp smb:
  Name=slw-nas
  IPv4=192.168.1.42
  IPv6=fe80::265e:beff:fe69:a313
  Hostname=slw-nas.local
  TTL=10
5000/tcp qdiscover:
  Name=slw-nas
  IPv4=192.168.1.42
  IPv6=fe80::265e:beff:fe69:a313
  Hostname=slw-nas.local
  TTL=10
  accessType=https,accessPort=86,model=TS-X64,displayModel=TS-464C,fwVer=5.2.9,fwBuildNum=20260214
device-info:
  Name=slw-nas(AFP)
  IPv4=192.168.1.42
  IPv6=fe80::265e:beff:fe69:a313
  Hostname=slw-nas.local
  TTL=10
  model=Xserve
548/tcp afpovertcp:
  Name=slw-nas(AFP)
  IPv4=192.168.1.42
  IPv6=fe80::265e:beff:fe69:a313
  Hostname=slw-nas.local
  TTL=10
answers:
  PTR:
    _workstation._tcp.local
    _http._tcp.local
    _smb._tcp.local
    _qdiscover._tcp.local
    _device-info._tcp.local
    _afpovertcp._tcp.local
`
	var buf bytes.Buffer
	if err := Text(&buf, res); err != nil {
		t.Fatalf("render: %v", err)
	}
	got := buf.String()
	if got != want {
		t.Errorf("render mismatch\n--- got ---\n%s\n--- want ---\n%s\n--- diff ---\n%s",
			got, want, firstDiff(got, want))
	}
}

func firstDiff(a, b string) string {
	al := strings.Split(a, "\n")
	bl := strings.Split(b, "\n")
	n := len(al)
	if len(bl) < n {
		n = len(bl)
	}
	for i := 0; i < n; i++ {
		if al[i] != bl[i] {
			return "line " + itoa(i+1) + ":\n  got:  " + al[i] + "\n  want: " + bl[i]
		}
	}
	if len(al) != len(bl) {
		return "length mismatch: got " + itoa(len(al)) + " lines, want " + itoa(len(bl))
	}
	return ""
}

func itoa(i int) string {
	if i == 0 {
		return "0"
	}
	neg := false
	if i < 0 {
		neg = true
		i = -i
	}
	var buf [20]byte
	pos := len(buf)
	for i > 0 {
		pos--
		buf[pos] = byte('0' + i%10)
		i /= 10
	}
	if neg {
		pos--
		buf[pos] = '-'
	}
	return string(buf[pos:])
}
