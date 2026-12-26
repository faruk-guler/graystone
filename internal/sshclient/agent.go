package sshclient

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
)

// ErrAgent reports that no SSH agent can help with a login, for the reason it wraps.
var ErrAgent = errors.New("SSH agent")

var (
	errNoAgent = fmt.Errorf("%w: none is running (start the Windows ssh-agent service or Pageant)", ErrAgent)
	errNoKeys  = fmt.Errorf("%w: it holds no keys (add one with ssh-add or in Pageant)", ErrAgent)
)

// maxAgentMessage bounds one message in either direction, as in Pageant.
const maxAgentMessage = 256 << 10

// errAgentAbsent is what an agentSource returns when that agent is not running.
var errAgentAbsent = errors.New("not running")

// agentSource connects to one kind of agent. exchange sends it one message, without the
// length in front, and returns the answer the same way.
type agentSource func() (exchange func([]byte) ([]byte, error), done func(), err error)

// agentSigners returns the keys of every running agent. The signers work until done is
// called or ctx ends, even if an agent never answers.
func agentSigners(ctx context.Context) (signers []ssh.Signer, done func(), err error) {
	ctx, cancel := context.WithCancel(ctx)
	seen := map[string]bool{}
	reason := errNoAgent
	for _, source := range agentSources {
		exchange, closeAgent, err := source()
		if err != nil {
			if !errors.Is(err, errAgentAbsent) {
				reason = fmt.Errorf("%w: %v", ErrAgent, err)
			}
			continue
		}
		near, far := net.Pipe()
		failed := make(chan error, 1)
		context.AfterFunc(ctx, func() { _ = near.Close() })
		go func() {
			defer closeAgent()
			defer far.Close() // after the reason is known
			failed <- relayAgent(far, exchange)
		}()
		keys, err := agent.NewClient(near).Signers()
		if err != nil {
			// The library only sees that the conversation ended.
			select {
			case cause := <-failed:
				err = cause
			default:
			}
			reason = fmt.Errorf("%w: %v", ErrAgent, err)
			continue
		}
		if reason == errNoAgent {
			reason = errNoKeys
		}
		for _, k := range keys {
			// The same key may be in both agents. Offering it twice would use up the
			// tries the server grants.
			if id := string(k.PublicKey().Marshal()); !seen[id] {
				seen[id] = true
				signers = append(signers, k)
			}
		}
	}
	if len(signers) == 0 {
		cancel()
		return nil, nil, reason
	}
	return signers, cancel, nil
}

// relayAgent passes messages from conn to the agent one at a time, until one side ends.
// Neither a Windows pipe nor Pageant can read and write at once, which the library's client
// does.
func relayAgent(conn net.Conn, exchange func([]byte) ([]byte, error)) error {
	for {
		msg, err := readAgentMessage(conn)
		if err != nil {
			return err
		}
		answer, err := exchange(msg)
		if err != nil {
			return err
		}
		if _, err := conn.Write(agentMessage(answer)); err != nil {
			return err
		}
	}
}

func agentMessage(body []byte) []byte {
	return append(binary.BigEndian.AppendUint32(nil, uint32(len(body))), body...)
}

func readAgentMessage(r io.Reader) ([]byte, error) {
	var size [4]byte
	if _, err := io.ReadFull(r, size[:]); err != nil {
		return nil, err
	}
	n := binary.BigEndian.Uint32(size[:])
	if n > maxAgentMessage {
		return nil, fmt.Errorf("agent message of %d bytes", n)
	}
	body := make([]byte, n)
	_, err := io.ReadFull(r, body)
	return body, err
}

// patientSigner tells the login when the agent is asked for a signature: it may be waiting
// for a passphrase, a PIN or a touch.
type patientSigner struct {
	ssh.AlgorithmSigner
	pause, resume func()
}

func (s patientSigner) Sign(rand io.Reader, data []byte) (*ssh.Signature, error) {
	return s.SignWithAlgorithm(rand, data, "")
}

func (s patientSigner) SignWithAlgorithm(rand io.Reader, data []byte, algorithm string) (*ssh.Signature, error) {
	s.pause()
	defer s.resume()
	return s.AlgorithmSigner.SignWithAlgorithm(rand, data, algorithm)
}
