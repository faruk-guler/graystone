package sshclient

import (
	"errors"
	"slices"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"
)

// ErrSecondStep reports a server that accepted the key but not the code or password it
// asked for next.
var ErrSecondStep = errors.New("the server accepted the key, but not the second login step")

// maxSecondStepTries is how often one step may be answered, as in OpenSSH's client.
const maxSecondStepTries = 3

// approvalTimeout replaces handshakeTimeout once a person is involved: the server may be
// waiting for a tap on a phone.
const approvalTimeout = 2 * time.Minute

const (
	methodKbdInt   = "keyboard-interactive"
	methodPassword = "password"
)

// secondStep answers a server that wants more than the key. Nothing is offered before
// the key is accepted, so an ordinary key login never asks anything.
type secondStep struct {
	cred Credential
	// passwordQuestion is shown when the server wants a password and has no question of
	// its own.
	passwordQuestion string

	passed int  // steps the server has accepted, the key being the first
	tries  int  // answers given to the current step
	heard  bool // the server put a challenge after the last offer
	cold   bool // it offers keyboard-interactive but refuses to start it
	last   string
	said   bool  // the user knows that the last answer was refused
	failed error // why there is no point in going on
}

// next is the ssh.ClientConfig.AuthCallback. (nil, nil) leaves the choice to the library.
func (s *secondStep) next(c *ssh.ClientAuthContext) (ssh.AuthMethod, error) {
	if len(c.PartialSuccessMethods) == 0 || s.cred.Interact == nil {
		return nil, nil
	}
	if s.failed != nil {
		return nil, s.failed
	}
	if n := len(c.PartialSuccessMethods); n != s.passed {
		s.passed, s.tries, s.cold = n, 0, false
	} else if s.last == methodKbdInt && !s.heard {
		s.cold, s.tries = true, 0
	}
	if s.tries == maxSecondStepTries {
		s.failed = ErrSecondStep
		return nil, s.failed
	}
	s.last, s.heard, s.said = "", false, false
	switch {
	case !s.cold && slices.Contains(c.AllowedMethods, methodKbdInt):
		s.last = methodKbdInt
		s.tries++
		cred := s.cred
		cred.Interact = s.ask
		answer := answerChallenge(cred)
		return ssh.KeyboardInteractive(func(name, instruction string, questions []string, echos []bool) ([]string, error) {
			s.heard = true
			return answer(name, instruction, questions, echos)
		}), nil
	case slices.Contains(c.AllowedMethods, methodPassword):
		s.last = methodPassword
		s.tries++
		return ssh.PasswordCallback(func() (string, error) { return s.ask(s.passwordQuestion, false) }), nil
	}
	return nil, nil
}

// ask puts a question to the user and says when it is asked again because the last
// answer was refused.
func (s *secondStep) ask(question string, echo bool) (string, error) {
	if s.tries > 1 && !s.said {
		question = "Not accepted, try again. " + question
	}
	s.said = true
	answer, err := s.cred.Interact(question, echo)
	if err != nil {
		s.failed = err
	}
	return answer, err
}

// refused reports whether err means that the server took the key and then turned the
// login down, as opposed to a broken connection.
func (s *secondStep) refused(err error) bool {
	if s.passed == 0 {
		return false
	}
	return errors.Is(s.failed, ErrSecondStep) || AuthFailed(err) ||
		strings.Contains(err.Error(), kbdIntColdRejectMarker) ||
		// The server hangs up after too many tries (MaxAuthTries).
		strings.Contains(err.Error(), "ssh: disconnect")
}
