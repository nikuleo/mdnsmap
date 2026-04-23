package mdns

import (
	"context"
	"errors"
	"log"
	"net"
	"os"
	"time"

	"github.com/miekg/dns"
)

// recvLoop reads packets until deadline or ctx cancelled, merging into state.
func recvLoop(ctx context.Context, c *net.UDPConn, state *State, deadline time.Time, logger *log.Logger) {
	buf := make([]byte, 9000)
	for {
		if err := ctx.Err(); err != nil {
			return
		}
		remaining := time.Until(deadline)
		if remaining <= 0 {
			return
		}
		if err := c.SetReadDeadline(deadline); err != nil {
			return
		}
		n, _, err := c.ReadFromUDP(buf)
		if err != nil {
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				return
			}
			if errors.Is(err, net.ErrClosed) || errors.Is(err, os.ErrClosed) {
				return
			}
			if logger != nil {
				logger.Printf("read error: %v", err)
			}
			return
		}
		if n <= 0 {
			continue
		}
		msg := &dns.Msg{}
		if err := msg.Unpack(buf[:n]); err != nil {
			if logger != nil {
				logger.Printf("unpack error: %v", err)
			}
			continue
		}
		state.Merge(msg)
	}
}
