package mdns

import (
	"fmt"
	"net"
	"strings"
)

const (
	MulticastAddrV4 = "224.0.0.251"
	MulticastAddrV6 = "ff02::fb"
	MulticastPort   = 5353
)

var (
	multicastUDP4 = &net.UDPAddr{IP: net.ParseIP(MulticastAddrV4), Port: MulticastPort}
	multicastUDP6 = &net.UDPAddr{IP: net.ParseIP(MulticastAddrV6), Port: MulticastPort}
)

// SelectInterfaces returns the interfaces we should scan on.
// If names is empty, all UP, multicast-capable, non-loopback(-preferred) ifaces are returned.
// Loopback is still included last so that unit tests using loopback responders work.
func SelectInterfaces(names []string) ([]net.Interface, error) {
	all, err := net.Interfaces()
	if err != nil {
		return nil, fmt.Errorf("list interfaces: %w", err)
	}
	if len(names) > 0 {
		byName := map[string]net.Interface{}
		for _, ifi := range all {
			byName[ifi.Name] = ifi
		}
		out := make([]net.Interface, 0, len(names))
		for _, n := range names {
			ifi, ok := byName[strings.TrimSpace(n)]
			if !ok {
				return nil, fmt.Errorf("interface %q not found", n)
			}
			out = append(out, ifi)
		}
		return out, nil
	}
	var normal, loop []net.Interface
	for _, ifi := range all {
		if ifi.Flags&net.FlagUp == 0 {
			continue
		}
		if ifi.Flags&net.FlagMulticast == 0 {
			continue
		}
		if hasUsableAddr(ifi) {
			if ifi.Flags&net.FlagLoopback != 0 {
				loop = append(loop, ifi)
			} else {
				normal = append(normal, ifi)
			}
		}
	}
	return append(normal, loop...), nil
}

func hasUsableAddr(ifi net.Interface) bool {
	addrs, err := ifi.Addrs()
	if err != nil {
		return false
	}
	for _, a := range addrs {
		if ipn, ok := a.(*net.IPNet); ok {
			if ip4 := ipn.IP.To4(); ip4 != nil {
				return true
			}
		}
	}
	return false
}

// OpenV4 opens a UDP socket bound to the multicast group on the given interface.
// The returned socket can both send to 224.0.0.251:5353 and receive multicast replies.
func OpenV4(ifi *net.Interface) (*net.UDPConn, error) {
	c, err := net.ListenMulticastUDP("udp4", ifi, multicastUDP4)
	if err != nil {
		return nil, fmt.Errorf("listen multicast on %s: %w", ifi.Name, err)
	}
	_ = c.SetReadBuffer(1 << 20)
	return c, nil
}

// OpenV6 opens the IPv6 equivalent. Errors here are non-fatal (IPv6 is optional).
func OpenV6(ifi *net.Interface) (*net.UDPConn, error) {
	c, err := net.ListenMulticastUDP("udp6", ifi, multicastUDP6)
	if err != nil {
		return nil, fmt.Errorf("listen multicast v6 on %s: %w", ifi.Name, err)
	}
	_ = c.SetReadBuffer(1 << 20)
	return c, nil
}

func SendV4(c *net.UDPConn, msg []byte) error {
	_, err := c.WriteToUDP(msg, multicastUDP4)
	return err
}

func SendV6(c *net.UDPConn, msg []byte) error {
	_, err := c.WriteToUDP(msg, multicastUDP6)
	return err
}
