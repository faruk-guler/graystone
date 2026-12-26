// Package relay joins two connections, the way every kind of tunnel needs it.
package relay

import (
	"io"
	"net"
	"sync"
)

// Join copies bytes both ways until both directions have ended, then closes both
// connections. A side that has finished sending may still be waiting for the
// answer, so its end is passed on as a half-close and the other direction runs on.
func Join(a, b net.Conn) {
	var wg sync.WaitGroup
	wg.Add(2)
	oneWay := func(dst, src net.Conn) {
		defer wg.Done()
		if _, err := io.Copy(dst, src); err != nil {
			_ = a.Close()
			_ = b.Close()
			return
		}
		if h, ok := dst.(interface{ CloseWrite() error }); ok && h.CloseWrite() == nil {
			return
		}
		_ = dst.Close()
	}
	go oneWay(a, b)
	go oneWay(b, a)
	wg.Wait()
	_ = a.Close()
	_ = b.Close()
}
