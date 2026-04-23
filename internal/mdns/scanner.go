package mdns

import (
	"context"
	"fmt"
	"log"
	"net"
	"sync"
	"time"

	"github.com/nikuleo/mdnsmap/internal/model"
)

// Scan runs the three-phase mDNS discovery against all selected interfaces
// and returns a ScanResult (unfiltered). Use Filter() afterwards.
func Scan(ctx context.Context, cfg *model.Config, logger *log.Logger) (*model.ScanResult, error) {
	ifaces, err := SelectInterfaces(cfg.Ifaces)
	if err != nil {
		return nil, err
	}
	if len(ifaces) == 0 {
		return nil, fmt.Errorf("no multicast-capable interfaces found")
	}

	state := NewState()
	deadline := time.Now().Add(cfg.Timeout)

	// Phase budget: 50% initial meta, 30% follow-up PTR, 20% address fill.
	// Sends are fire-and-forget; the listeners drain until phase deadline.
	metaDeadline := time.Now().Add(cfg.Timeout / 2)
	ptrDeadline := time.Now().Add(cfg.Timeout * 4 / 5)

	conns := openAll(ifaces, cfg.IPv6, logger)
	if len(conns) == 0 {
		return nil, fmt.Errorf("no multicast sockets opened")
	}
	defer closeAll(conns)

	var wg sync.WaitGroup
	for _, c := range conns {
		wg.Add(1)
		go func(c netConn) {
			defer wg.Done()
			recvLoop(ctx, c.conn, state, deadline, logger)
		}(c)
	}

	// Phase 1: meta query
	if q, err := QueryMeta(); err == nil {
		broadcast(conns, q, logger)
	}
	waitUntil(ctx, metaDeadline)

	// Phase 2: per-service-type PTR for anything that didn't bring back instances.
	for _, svc := range state.UnknownInstanceServices() {
		if q, err := QueryPTR(svc); err == nil {
			broadcast(conns, q, logger)
		}
	}
	// Also re-ask all discovered types to maximise coverage for devices that
	// didn't piggy-back instance PTRs.
	for _, svc := range state.ServiceTypes() {
		if q, err := QueryPTR(svc); err == nil {
			broadcast(conns, q, logger)
		}
	}
	waitUntil(ctx, ptrDeadline)

	// Phase 3: backfill SRV/TXT and A/AAAA for any incomplete instance/host.
	for _, inst := range state.InstancesMissingSRVTXT() {
		if q, err := QuerySRVTXT(inst); err == nil {
			broadcast(conns, q, logger)
		}
	}
	for _, h := range state.HostsMissingAddr() {
		if q, err := QueryAddr(h); err == nil {
			broadcast(conns, q, logger)
		}
	}

	waitUntil(ctx, deadline)
	closeAll(conns) // unblock ReadFromUDP
	wg.Wait()

	return Aggregate(state, cfg.ActiveBanner), nil
}

type netConn struct {
	iface *net.Interface
	conn  *net.UDPConn
	v6    bool
}

func openAll(ifaces []net.Interface, withV6 bool, logger *log.Logger) []netConn {
	var out []netConn
	for i := range ifaces {
		ifi := ifaces[i]
		c, err := OpenV4(&ifi)
		if err != nil {
			if logger != nil {
				logger.Printf("v4 open on %s failed: %v", ifi.Name, err)
			}
		} else {
			out = append(out, netConn{iface: &ifi, conn: c, v6: false})
		}
		if withV6 {
			c6, err := OpenV6(&ifi)
			if err != nil {
				if logger != nil {
					logger.Printf("v6 open on %s failed: %v", ifi.Name, err)
				}
			} else {
				out = append(out, netConn{iface: &ifi, conn: c6, v6: true})
			}
		}
	}
	return out
}

func closeAll(conns []netConn) {
	for _, c := range conns {
		_ = c.conn.Close()
	}
}

func broadcast(conns []netConn, msg []byte, logger *log.Logger) {
	for _, c := range conns {
		var err error
		if c.v6 {
			err = SendV6(c.conn, msg)
		} else {
			err = SendV4(c.conn, msg)
		}
		if err != nil && logger != nil {
			logger.Printf("send on %s: %v", c.iface.Name, err)
		}
	}
}

func waitUntil(ctx context.Context, t time.Time) {
	d := time.Until(t)
	if d <= 0 {
		return
	}
	select {
	case <-ctx.Done():
	case <-time.After(d):
	}
}
