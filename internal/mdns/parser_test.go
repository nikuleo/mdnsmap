package mdns

import "testing"

func TestShortName(t *testing.T) {
	cases := []struct {
		in    string
		short string
		proto string
	}{
		{"_workstation._tcp.local.", "workstation", "tcp"},
		{"_http._tcp.local.", "http", "tcp"},
		{"_device-info._tcp.local.", "device-info", "tcp"},
		{"_services._dns-sd._udp.local.", "services", ""},
		{"_printer._udp.local.", "printer", "udp"},
		{"_weird", "weird", ""},
	}
	for _, tc := range cases {
		s, p := ShortName(tc.in)
		if s != tc.short || p != tc.proto {
			t.Errorf("%q: got (%q,%q), want (%q,%q)", tc.in, s, p, tc.short, tc.proto)
		}
	}
}

func TestParseLabelMAC(t *testing.T) {
	cases := []struct {
		in    string
		label string
		mac   string
	}{
		{"slw-nas [24:5e:be:69:a3:13]", "slw-nas", "24:5e:be:69:a3:13"},
		{"slw-nas", "slw-nas", ""},
		{"slw-nas(AFP)", "slw-nas(AFP)", ""},
		{"device [AA:BB:CC:DD:EE:FF]", "device", "AA:BB:CC:DD:EE:FF"},
	}
	for _, tc := range cases {
		l, m := ParseLabelMAC(tc.in)
		if l != tc.label || m != tc.mac {
			t.Errorf("%q: got (%q,%q), want (%q,%q)", tc.in, l, m, tc.label, tc.mac)
		}
	}
}
