package mdns

import (
	"net"
	"strings"
	"sync"

	"github.com/miekg/dns"
)

// State collects RRs seen across the scan, keyed so that we can later flatten
// into Asset records. All mutators are goroutine-safe.
type State struct {
	mu sync.Mutex

	// serviceTypes preserves discovery order of _services._dns-sd._udp PTR answers.
	serviceTypes    []string
	serviceTypeSeen map[string]struct{}

	// instances keyed by instance FQDN (lowercased, with trailing dot).
	instances map[string]*instance

	// instance list per service type, preserves discovery order.
	byService    map[string][]string
	byServiceSet map[string]map[string]struct{}

	// hosts keyed by target hostname (SRV.Target).
	hosts map[string]*host

	// raw RR text per instance, for debug output.
	rawByInstance map[string][]string
}

type instance struct {
	FQDN       string
	Label      string
	Service    string
	HasSRV     bool
	SRVPort    uint16
	SRVTarget  string
	TXT        map[string]string
	TXTOrder   []string
	RawTXT     []string
	TTL        uint32
	srvTXTSent bool
}

type host struct {
	FQDN     string
	IPv4     []net.IP
	IPv6     []net.IP
	addrSent bool
}

func NewState() *State {
	return &State{
		serviceTypeSeen: map[string]struct{}{},
		instances:       map[string]*instance{},
		byService:       map[string][]string{},
		byServiceSet:    map[string]map[string]struct{}{},
		hosts:           map[string]*host{},
		rawByInstance:   map[string][]string{},
	}
}

func (s *State) ServiceTypes() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]string, len(s.serviceTypes))
	copy(out, s.serviceTypes)
	return out
}

func (s *State) Instances() map[string]*instance {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make(map[string]*instance, len(s.instances))
	for k, v := range s.instances {
		out[k] = v
	}
	return out
}

// ServiceOrder returns service FQDNs in discovery order (from _services._dns-sd._udp PTR).
func (s *State) ServiceOrder() []string { return s.ServiceTypes() }

// InstanceOrder returns instance FQDNs for a given service in discovery order.
func (s *State) InstanceOrder(service string) []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	key := strings.ToLower(dns.Fqdn(service))
	out := make([]string, len(s.byService[key]))
	copy(out, s.byService[key])
	return out
}

func (s *State) Host(name string) *host {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.hosts[strings.ToLower(dns.Fqdn(name))]
}

// Merge ingests one DNS message. Called for every received packet.
func (s *State) Merge(msg *dns.Msg) {
	s.mu.Lock()
	defer s.mu.Unlock()
	all := make([]dns.RR, 0, len(msg.Answer)+len(msg.Ns)+len(msg.Extra))
	all = append(all, msg.Answer...)
	all = append(all, msg.Ns...)
	all = append(all, msg.Extra...)
	for _, rr := range all {
		s.ingest(rr)
	}
}

func (s *State) ingest(rr dns.RR) {
	hdr := rr.Header()
	name := strings.ToLower(hdr.Name)
	switch v := rr.(type) {
	case *dns.PTR:
		ptr := strings.ToLower(v.Ptr)
		if name == MetaServiceName {
			s.addServiceType(ptr, hdr.Ttl)
			return
		}
		// service-type -> instance
		s.addInstance(name, ptr, hdr.Ttl, rr.String())
	case *dns.SRV:
		inst := s.ensureInstance(name)
		inst.HasSRV = true
		inst.SRVPort = v.Port
		inst.SRVTarget = strings.ToLower(v.Target)
		if hdr.Ttl > 0 && (inst.TTL == 0 || hdr.Ttl < inst.TTL) {
			inst.TTL = hdr.Ttl
		}
		s.rawByInstance[name] = append(s.rawByInstance[name], rr.String())
		s.ensureHost(inst.SRVTarget)
	case *dns.TXT:
		inst := s.ensureInstance(name)
		for _, kv := range v.Txt {
			inst.RawTXT = append(inst.RawTXT, kv)
			key, val := splitKV(kv)
			if key == "" {
				continue
			}
			if _, seen := inst.TXT[key]; !seen {
				inst.TXTOrder = append(inst.TXTOrder, key)
			}
			inst.TXT[key] = val
		}
		if hdr.Ttl > 0 && (inst.TTL == 0 || hdr.Ttl < inst.TTL) {
			inst.TTL = hdr.Ttl
		}
		s.rawByInstance[name] = append(s.rawByInstance[name], rr.String())
	case *dns.A:
		h := s.ensureHost(name)
		if v.A != nil && !containsIP(h.IPv4, v.A) {
			h.IPv4 = append(h.IPv4, v.A)
		}
	case *dns.AAAA:
		h := s.ensureHost(name)
		if v.AAAA != nil && !containsIP(h.IPv6, v.AAAA) {
			h.IPv6 = append(h.IPv6, v.AAAA)
		}
	}
}

func (s *State) addServiceType(fqdn string, ttl uint32) {
	fqdn = strings.ToLower(fqdn)
	if fqdn == "" {
		return
	}
	if _, ok := s.serviceTypeSeen[fqdn]; ok {
		return
	}
	s.serviceTypeSeen[fqdn] = struct{}{}
	s.serviceTypes = append(s.serviceTypes, fqdn)
}

func (s *State) addInstance(service, instFQDN string, ttl uint32, raw string) {
	service = strings.ToLower(service)
	instFQDN = strings.ToLower(instFQDN)
	s.addServiceType(service, ttl)
	inst := s.ensureInstance(instFQDN)
	if inst.Service == "" {
		inst.Service = service
	}
	if ttl > 0 && (inst.TTL == 0 || ttl < inst.TTL) {
		inst.TTL = ttl
	}
	set, ok := s.byServiceSet[service]
	if !ok {
		set = map[string]struct{}{}
		s.byServiceSet[service] = set
	}
	if _, already := set[instFQDN]; !already {
		set[instFQDN] = struct{}{}
		s.byService[service] = append(s.byService[service], instFQDN)
	}
	s.rawByInstance[instFQDN] = append(s.rawByInstance[instFQDN], raw)
}

func (s *State) ensureInstance(fqdn string) *instance {
	fqdn = strings.ToLower(fqdn)
	inst, ok := s.instances[fqdn]
	if !ok {
		inst = &instance{
			FQDN:     fqdn,
			Label:    instanceLabel(fqdn),
			Service:  instanceService(fqdn),
			TXT:      map[string]string{},
			TXTOrder: []string{},
		}
		s.instances[fqdn] = inst
	}
	return inst
}

func (s *State) ensureHost(fqdn string) *host {
	fqdn = strings.ToLower(fqdn)
	h, ok := s.hosts[fqdn]
	if !ok {
		h = &host{FQDN: fqdn}
		s.hosts[fqdn] = h
	}
	return h
}

// InstancesMissingSRVTXT returns instances without SRV or TXT so far.
func (s *State) InstancesMissingSRVTXT() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []string
	for name, inst := range s.instances {
		if inst.srvTXTSent {
			continue
		}
		if !inst.HasSRV || len(inst.TXT) == 0 {
			inst.srvTXTSent = true
			out = append(out, name)
		}
	}
	return out
}

// HostsMissingAddr returns SRV target hostnames without any A/AAAA record yet.
func (s *State) HostsMissingAddr() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []string
	for name, h := range s.hosts {
		if h.addrSent {
			continue
		}
		if len(h.IPv4) == 0 && len(h.IPv6) == 0 {
			h.addrSent = true
			out = append(out, name)
		}
	}
	return out
}

// UnknownInstanceServices returns service types for which we have zero instances yet.
func (s *State) UnknownInstanceServices() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []string
	for _, svc := range s.serviceTypes {
		if len(s.byService[svc]) == 0 {
			out = append(out, svc)
		}
	}
	return out
}

func (s *State) RawForInstance(fqdn string) []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	fqdn = strings.ToLower(fqdn)
	src := s.rawByInstance[fqdn]
	out := make([]string, len(src))
	copy(out, src)
	return out
}

func splitKV(s string) (string, string) {
	idx := strings.IndexByte(s, '=')
	if idx < 0 {
		return strings.ToLower(s), ""
	}
	return strings.ToLower(s[:idx]), s[idx+1:]
}

func containsIP(list []net.IP, ip net.IP) bool {
	for _, e := range list {
		if e.Equal(ip) {
			return true
		}
	}
	return false
}

// instanceService returns the service FQDN for an instance like "slw-nas._http._tcp.local."
// by stripping the left-most label.
func instanceService(fqdn string) string {
	fqdn = dns.Fqdn(fqdn)
	// find first '.' not escaped
	idx := strings.IndexByte(fqdn, '.')
	if idx < 0 {
		return ""
	}
	return strings.ToLower(fqdn[idx+1:])
}

// instanceLabel returns the left-most label, e.g. "slw-nas" from "slw-nas._http._tcp.local."
func instanceLabel(fqdn string) string {
	idx := strings.IndexByte(fqdn, '.')
	if idx < 0 {
		return fqdn
	}
	return fqdn[:idx]
}
