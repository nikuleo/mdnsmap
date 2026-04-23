package mdns

import (
	"bytes"
	"net"
	"strings"
	"testing"

	"github.com/miekg/dns"
	"github.com/nikuleo/mdnsmap/internal/model"
	"github.com/nikuleo/mdnsmap/internal/output"
)

// TestEndToEndAggregate feeds synthesized mDNS responses into the State,
// runs Aggregate + Filter, and checks the rendered text matches the PRD
// example shape. This exercises the ingest path that Scan() uses in prod.
func TestEndToEndAggregate(t *testing.T) {
	s := NewState()

	// Meta answer: which service types exist.
	metaMsg := &dns.Msg{}
	metaMsg.Answer = []dns.RR{
		ptr(MetaServiceName, "_workstation._tcp.local."),
		ptr(MetaServiceName, "_http._tcp.local."),
		ptr(MetaServiceName, "_device-info._tcp.local."),
	}
	s.Merge(metaMsg)

	// Service-type PTRs + SRV/TXT/A/AAAA piggybacked in Additional.
	workstationInstance := `slw-nas [24:5e:be:69:a3:13]._workstation._tcp.local.`
	httpInstance := `slw-nas._http._tcp.local.`
	deviceInfoInstance := `slw-nas._device-info._tcp.local.`
	targetHost := "slw-nas.local."
	v4 := net.ParseIP("192.168.1.42")
	v6 := net.ParseIP("fe80::265e:beff:fe69:a313")
	ttl := uint32(10)

	ans := &dns.Msg{}
	ans.Answer = []dns.RR{
		ptr("_workstation._tcp.local.", workstationInstance),
		ptr("_http._tcp.local.", httpInstance),
		ptr("_device-info._tcp.local.", deviceInfoInstance),
	}
	ans.Extra = []dns.RR{
		srv(workstationInstance, 9, targetHost, ttl),
		srv(httpInstance, 5000, targetHost, ttl),
		txt(httpInstance, []string{"path=/"}, ttl),
		txt(deviceInfoInstance, []string{"model=Xserve"}, ttl),
		a(targetHost, v4, ttl),
		aaaa(targetHost, v6, ttl),
	}
	s.Merge(ans)

	res := Aggregate(s, false)

	// Sanity: right assets, right order.
	if len(res.Assets) != 3 {
		t.Fatalf("got %d assets, want 3", len(res.Assets))
	}
	if res.Assets[0].Short != "workstation" {
		t.Errorf("first asset short=%q, want workstation", res.Assets[0].Short)
	}
	if res.Assets[0].MAC != "24:5e:be:69:a3:13" {
		t.Errorf("workstation MAC=%q", res.Assets[0].MAC)
	}
	if res.Assets[1].TXT["path"] != "/" {
		t.Errorf("http path=%q, want /", res.Assets[1].TXT["path"])
	}
	deviceInfo := res.Assets[2]
	if deviceInfo.HasSRV {
		t.Errorf("device-info should have no SRV")
	}
	if deviceInfo.TXT["model"] != "Xserve" {
		t.Errorf("device-info model=%q, want Xserve", deviceInfo.TXT["model"])
	}

	// Filter: ports 1-10000 keeps workstation+http, drops device-info
	// (SRV-less services are dropped when port filter is active).
	filtered := Filter(res, &model.Config{PortRanges: []model.PortRange{{Min: 1, Max: 10000}}})
	if len(filtered.Assets) != 2 {
		t.Errorf("filtered got %d assets, want 2 (workstation+http)", len(filtered.Assets))
	}

	// Render end-to-end on unfiltered result; check a few anchors.
	var buf bytes.Buffer
	if err := output.Text(&buf, res); err != nil {
		t.Fatalf("render: %v", err)
	}
	out := buf.String()
	for _, anchor := range []string{
		"9/tcp workstation:",
		"Name=slw-nas [24:5e:be:69:a3:13]",
		"IPv4=192.168.1.42",
		"IPv6=fe80::265e:beff:fe69:a313",
		"Hostname=slw-nas.local",
		"TTL=10",
		"5000/tcp http:",
		"path=/",
		"device-info:",
		"model=Xserve",
		"answers:",
		"  PTR:",
		"    _workstation._tcp.local",
		"    _http._tcp.local",
		"    _device-info._tcp.local",
	} {
		if !strings.Contains(out, anchor) {
			t.Errorf("render missing %q\n--- output ---\n%s", anchor, out)
		}
	}
}

func hdr(name string, rrtype uint16, ttl uint32) dns.RR_Header {
	return dns.RR_Header{Name: dns.Fqdn(name), Rrtype: rrtype, Class: dns.ClassINET, Ttl: ttl}
}

func ptr(owner, target string) *dns.PTR {
	return &dns.PTR{Hdr: hdr(owner, dns.TypePTR, 10), Ptr: dns.Fqdn(target)}
}

func srv(owner string, port uint16, target string, ttl uint32) *dns.SRV {
	return &dns.SRV{Hdr: hdr(owner, dns.TypeSRV, ttl), Port: port, Target: dns.Fqdn(target)}
}

func txt(owner string, strs []string, ttl uint32) *dns.TXT {
	return &dns.TXT{Hdr: hdr(owner, dns.TypeTXT, ttl), Txt: strs}
}

func a(owner string, ip net.IP, ttl uint32) *dns.A {
	return &dns.A{Hdr: hdr(owner, dns.TypeA, ttl), A: ip.To4()}
}

func aaaa(owner string, ip net.IP, ttl uint32) *dns.AAAA {
	return &dns.AAAA{Hdr: hdr(owner, dns.TypeAAAA, ttl), AAAA: ip.To16()}
}
