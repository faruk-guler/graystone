package main

import (
	"context"
	"fmt"
	"net"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode"

	"golang.org/x/crypto/ssh"

	"graystone/internal/relay"
	"graystone/internal/sessionstore"
	"graystone/internal/socks"
)

type tunnel struct {
	ID         string
	SessionID  string
	Name       string
	LocalPort  int
	RemoteHost string
	RemotePort int
	// dynamic marks a SOCKS5 (-D) forward, which has no fixed destination.
	// remote marks a reverse (-R) forward: the server listens on RemoteHost:RemotePort
	// and each connection is delivered to 127.0.0.1:LocalPort here.
	// bindAll listens on every interface instead of loopback; for a reverse forward
	// that is asked of the server.
	dynamic bool
	remote  bool
	bindAll bool
	// profileAddr is the "host:port" of the SSH server the definition belongs to.
	profileAddr string
	// defID is the key in tunnels.json, empty until it is first saved.
	defID string
	// autoStart starts the tunnel with each new connection to its server.
	autoStart bool
	listener  net.Listener
}

// running reports whether the forward is live; a stopped one has no listener.
func (t *tunnel) running() bool { return t.listener != nil }

// listenerCloseTimeout bounds closing a forwarded port. For a reverse forward that
// is a request to the server, and a dead link would never answer it.
var listenerCloseTimeout = 5 * time.Second

func closeListener(ln net.Listener) error {
	done := make(chan error, 1)
	go func() { done <- ln.Close() }()
	select {
	case err := <-done:
		return err
	case <-time.After(listenerCloseTimeout):
		return fmt.Errorf("the server did not confirm closing the port")
	}
}

// localAddr is where this machine listens. remoteAddr is the destination, or for a
// reverse forward the address the server listens on.
func (t *tunnel) localAddr() string {
	host := "127.0.0.1"
	if t.bindAll {
		host = "0.0.0.0"
	}
	return fmt.Sprintf("%s:%d", host, t.LocalPort)
}

func (t *tunnel) remoteAddr() string {
	if t.dynamic {
		return ""
	}
	if t.remote && t.RemoteHost == "" {
		// The server's own choice, which is loopback, or every interface.
		if t.bindAll {
			return "0.0.0.0:" + strconv.Itoa(t.RemotePort)
		}
		return "localhost:" + strconv.Itoa(t.RemotePort)
	}
	return sessionstore.HostPort(t.RemoteHost, t.RemotePort)
}

// serverBindAddr is what the server is asked to listen on. An empty host leaves the
// choice to it.
func (t *tunnel) serverBindAddr() string {
	host := t.RemoteHost
	if host == "" && t.bindAll {
		// sshd grants this only with GatewayPorts.
		host = "0.0.0.0"
	}
	return net.JoinHostPort(host, strconv.Itoa(t.RemotePort))
}

// localTarget is where a reverse forward delivers its connections on this machine.
func (t *tunnel) localTarget() string {
	return net.JoinHostPort("127.0.0.1", strconv.Itoa(t.LocalPort))
}

// kind is the machine-readable tunnel type the frontend branches on.
func (t *tunnel) kind() string {
	switch {
	case t.dynamic:
		return "dynamic"
	case t.remote:
		return "remote"
	}
	return "local"
}

// The names of the tunnel types on screen.
const (
	tunnelTypeLocal   = "Local (-L)"
	tunnelTypeDynamic = "Dynamic (SOCKS)"
	tunnelTypeRemote  = "Remote (-R)"
)

// typeName is the display label for the Type column.
func (t *tunnel) typeName() string {
	switch {
	case t.dynamic:
		return tunnelTypeDynamic
	case t.remote:
		return tunnelTypeRemote
	}
	return tunnelTypeLocal
}

// forwardHostRE accepts DNS names. It rejects what pasting a URL or "[host]:port"
// leaves behind.
var forwardHostRE = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*$`)

// validForwardHost refuses a destination that can never work, above all a port typed
// into the host box ("442"), which is a legal DNS label.
func validForwardHost(host string) error {
	h := strings.TrimSpace(host)
	if h == "" {
		return fmt.Errorf("destination host required")
	}
	if net.ParseIP(h) != nil {
		return nil
	}
	if !forwardHostRE.MatchString(h) {
		return fmt.Errorf("destination host %q is not a valid name or address", h)
	}
	if !strings.Contains(h, ".") && strings.IndexFunc(h, unicode.IsLetter) < 0 {
		return fmt.Errorf("destination host %q looks like a port, not a host", h)
	}
	return nil
}

// tunnelDialTimeout bounds the dial of a forwarded connection, for targets that swallow
// packets. A var for the tests.
var tunnelDialTimeout = 15 * time.Second

// sshDialer is the part of *ssh.Client the forwarders use, so tests can replace it.
type sshDialer interface {
	DialContext(ctx context.Context, network, addr string) (net.Conn, error)
}

// dialBounded dials target through the SSH link, within tunnelDialTimeout.
func dialBounded(d sshDialer, network, target string) (net.Conn, error) {
	ctx, cancel := context.WithTimeout(context.Background(), tunnelDialTimeout)
	defer cancel()
	return d.DialContext(ctx, network, target)
}

// validate refuses a tunnel that could never carry a connection.
func (t *tunnel) validate() error {
	if err := validPort("local", t.LocalPort); err != nil {
		return err
	}
	if t.dynamic {
		return nil
	}
	if err := validPort("remote", t.RemotePort); err != nil {
		return err
	}
	if t.remote && strings.TrimSpace(t.RemoteHost) == "" {
		return nil // the server chooses the address
	}
	return validForwardHost(t.RemoteHost)
}

// defaultName is the name of a tunnel the user gave none.
func (t *tunnel) defaultName() string {
	switch {
	case t.dynamic:
		return fmt.Sprintf("SOCKS on %d", t.LocalPort)
	case t.remote:
		return fmt.Sprintf("%s \u2192 localhost:%d", t.remoteAddr(), t.LocalPort)
	}
	return fmt.Sprintf("%d \u2192 %s", t.LocalPort, t.remoteAddr())
}

// route describes the tunnel for the log.
func (t *tunnel) route() string {
	switch {
	case t.dynamic:
		return t.localAddr() + " (SOCKS)"
	case t.remote:
		return "reverse " + t.remoteAddr() + " -> " + t.localTarget()
	}
	return t.localAddr() + " -> " + t.remoteAddr()
}

// open opens the port: on this machine, or on the server for a reverse forward.
// There a refusal means the port is taken or GatewayPorts is off.
func (t *tunnel) open(client *ssh.Client) (net.Listener, error) {
	if t.remote {
		ln, err := client.Listen("tcp", t.serverBindAddr())
		if err != nil {
			return nil, fmt.Errorf("remote listen %s: %w", t.remoteAddr(), err)
		}
		return ln, nil
	}
	ln, err := net.Listen("tcp", t.localAddr())
	if err != nil {
		return nil, fmt.Errorf("listen %s: %w", t.localAddr(), err)
	}
	return ln, nil
}

// serve carries the connections of ln until it is closed. t must be a copy, because
// the row may be edited meanwhile.
func (t tunnel) serve(dialer sshDialer, ln net.Listener) {
	handle := func(conn net.Conn) { forward(dialer, conn, t.remoteAddr()) }
	switch {
	case t.dynamic:
		handle = func(conn net.Conn) { serveSOCKS(dialer, conn) }
	case t.remote:
		handle = func(conn net.Conn) { forwardLocal(conn, t.localTarget()) }
	}
	for {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		go handle(conn)
	}
}

// serveSOCKS serves one SOCKS5 client. Its errors are not logged: a client that hangs
// up during the handshake is normal.
func serveSOCKS(dialer sshDialer, conn net.Conn) {
	_ = socks.Serve(conn, func(network, addr string) (net.Conn, error) {
		return dialBounded(dialer, network, addr)
	})
}

// forward connects a local client to target on the far side.
func forward(dialer sshDialer, conn net.Conn, target string) {
	defer conn.Close()
	remote, err := dialBounded(dialer, "tcp", target)
	if err != nil {
		return
	}
	relay.Join(conn, remote)
}

// forwardLocal connects a client of a reverse forward to target on this machine.
func forwardLocal(remote net.Conn, target string) {
	defer remote.Close()
	d := &net.Dialer{Timeout: tunnelDialTimeout}
	local, err := d.Dial("tcp", target)
	if err != nil {
		return
	}
	relay.Join(remote, local)
}
