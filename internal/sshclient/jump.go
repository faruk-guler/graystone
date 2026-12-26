package sshclient

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"
)

// ErrJumpRefused reports a jump server that is not allowed to connect any further.
var ErrJumpRefused = errors.New("the jump server does not allow connections to other servers (AllowTcpForwarding)")

// DialThrough connects to addr from the server behind client.
func DialThrough(ctx context.Context, client *ssh.Client, addr string, timeout time.Duration) (net.Conn, error) {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	ch, err := client.DialContext(ctx, "tcp", addr)
	if err != nil {
		var open *ssh.OpenChannelError
		if errors.As(err, &open) && open.Reason == ssh.Prohibited {
			return nil, fmt.Errorf("%w: %v", ErrJumpRefused, err)
		}
		return nil, err
	}
	return newJumpConn(ch), nil
}

// Alive reports whether the server behind client answers within wait.
func Alive(client *ssh.Client, wait time.Duration) bool {
	reply := make(chan error, 1)
	go func() {
		_, _, err := client.SendRequest("keepalive@openssh.com", true, nil)
		reply <- err
	}()
	select {
	case err := <-reply:
		return err == nil // a refusal is an answer too, and no error
	case <-time.After(wait):
		return false
	}
}

// jumpConn makes an SSH channel usable as the socket of another SSH connection. A channel
// has no deadlines, and its Close waits for the far side to agree; over a dead jump server
// both would leave the login or the session hanging. The two pipes can be ended here at
// any time, whatever the channel is stuck in.
type jumpConn struct {
	net.Conn // the channel
	in       *io.PipeReader
	inEnd    *io.PipeWriter
	out      *io.PipeWriter
	outEnd   *io.PipeReader

	mu    sync.Mutex
	timer *time.Timer
}

func newJumpConn(ch net.Conn) *jumpConn {
	c := &jumpConn{Conn: ch}
	c.in, c.inEnd = io.Pipe()
	c.outEnd, c.out = io.Pipe()
	go func() {
		_, err := io.Copy(c.inEnd, ch)
		_ = c.inEnd.CloseWithError(err) // nil reads as EOF
	}()
	go func() {
		_, err := io.Copy(ch, c.outEnd)
		_ = c.outEnd.CloseWithError(err)
		_ = ch.Close()
	}()
	return c
}

func (c *jumpConn) Read(p []byte) (int, error)  { return c.in.Read(p) }
func (c *jumpConn) Write(p []byte) (int, error) { return c.out.Write(p) }

// end stops both directions at once; the channel itself is closed in the background.
func (c *jumpConn) end(err error) {
	_ = c.inEnd.CloseWithError(err)
	_ = c.outEnd.CloseWithError(err)
}

func (c *jumpConn) Close() error {
	_ = c.SetDeadline(time.Time{})
	c.end(net.ErrClosed)
	return nil
}

// SetDeadline ends the connection at t. Unlike a socket it cannot be used afterwards, which
// is all a login needs.
func (c *jumpConn) SetDeadline(t time.Time) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.timer != nil {
		c.timer.Stop()
		c.timer = nil
	}
	if t.IsZero() {
		return nil
	}
	var mine *time.Timer
	mine = time.AfterFunc(time.Until(t), func() {
		c.mu.Lock()
		current := c.timer == mine
		c.mu.Unlock()
		if current {
			c.end(os.ErrDeadlineExceeded)
		}
	})
	c.timer = mine
	return nil
}
