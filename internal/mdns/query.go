package mdns

import (
	"github.com/miekg/dns"
)

const MetaServiceName = "_services._dns-sd._udp.local."

func buildQuery(questions ...dns.Question) ([]byte, error) {
	m := &dns.Msg{}
	m.Id = 0
	m.RecursionDesired = false
	m.Question = questions
	return m.Pack()
}

func QueryMeta() ([]byte, error) {
	return buildQuery(dns.Question{
		Name:   MetaServiceName,
		Qtype:  dns.TypePTR,
		Qclass: dns.ClassINET,
	})
}

func QueryPTR(name string) ([]byte, error) {
	return buildQuery(dns.Question{
		Name:   dns.Fqdn(name),
		Qtype:  dns.TypePTR,
		Qclass: dns.ClassINET,
	})
}

// QuerySRVTXT requests SRV and TXT for a service instance in one packet.
func QuerySRVTXT(instance string) ([]byte, error) {
	n := dns.Fqdn(instance)
	return buildQuery(
		dns.Question{Name: n, Qtype: dns.TypeSRV, Qclass: dns.ClassINET},
		dns.Question{Name: n, Qtype: dns.TypeTXT, Qclass: dns.ClassINET},
	)
}

// QueryAddr requests A and AAAA for a hostname in one packet.
func QueryAddr(host string) ([]byte, error) {
	n := dns.Fqdn(host)
	return buildQuery(
		dns.Question{Name: n, Qtype: dns.TypeA, Qclass: dns.ClassINET},
		dns.Question{Name: n, Qtype: dns.TypeAAAA, Qclass: dns.ClassINET},
	)
}
