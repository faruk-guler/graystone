// Package follow tracks the working directory of a remote shell from the command
// lines typed into it, so the file pane can follow "cd".
//
// It is deliberately conservative. When a line may have moved the shell to a place
// it cannot name, the directory becomes unknown, and relative paths are ignored
// until an absolute one settles the matter again.
package follow

import (
	"path"
	"regexp"
	"strings"
)

// Shell is what is known about where a shell stands.
type Shell struct {
	Cwd  string // "" when unknown
	Prev string // where "cd -" leads, "" when unknown
	Home string
}

// segment is one simple command of a line.
type segment struct {
	words []string
	op    string // the operator in front of it
	// opaque: it contains something only the shell can expand.
	opaque bool
	// apart: it runs in a process of its own (a pipe, the background), so a cd in
	// it does not move the shell.
	apart bool
}

var mentionsCd = regexp.MustCompile(`(^|[\s;&|(])(cd|pushd|popd)([\s;&|)]|$)`)

// After returns where the shell stands once line has run. moved reports that it
// certainly changed directory. isDir tells whether a cd to that path would work.
func (s Shell) After(line string, isDir func(string) bool) (next Shell, moved bool) {
	tabbed := strings.ContainsRune(line, '\t')
	line = strings.TrimSpace(line)
	lost := Shell{Prev: s.Cwd, Home: s.Home}
	segs, subshell, ok := parse(line)
	if !ok || tabbed {
		// An open quote, or a completion whose text never passed through here.
		if mentionsCd.MatchString(line) {
			return lost, false
		}
		return s, false
	}
	if subshell {
		if strings.HasPrefix(line, "(") && strings.HasSuffix(line, ")") || !mentionsCd.MatchString(line) {
			return s, false
		}
		return lost, false
	}
	// The outcome of the last command: a cd is checked, the rest is not knowable.
	const unknown, worked, failed = 0, 1, 2
	last := unknown
	others := false // another command ran before
	for _, g := range segs {
		isCd := len(g.words) > 0 && (g.words[0] == "cd" || g.words[0] == "pushd" || g.words[0] == "popd")
		if g.op == "&&" && last == failed || g.op == "||" && last == worked {
			continue
		}
		if !isCd || g.apart {
			last, others = unknown, true
			continue
		}
		if g.op == "||" && last == unknown {
			return lost, false
		}
		target, known := s.target(g)
		if !known {
			return Shell{Prev: s.Cwd, Home: s.Home}, false
		}
		if !isDir(target) {
			if others {
				// It may still be making the directory, as in "git clone x && cd x".
				return lost, false
			}
			last = failed
			continue
		}
		s.Prev, s.Cwd = s.Cwd, target
		last, moved = worked, true
	}
	return s, moved
}

// target names the directory one cd or pushd leads to.
func (s Shell) target(g segment) (string, bool) {
	args := g.words[1:]
	if g.words[0] == "cd" {
		for len(args) > 0 && (args[0] == "--" || args[0] == "-L") {
			args = args[1:]
		}
	}
	if g.opaque || len(args) > 1 || g.words[0] == "popd" || (g.words[0] == "pushd" && len(args) == 0) {
		return "", false
	}
	home := s.Home
	if home == "" {
		home = "/"
	}
	arg := "~"
	if len(args) == 1 {
		arg = args[0]
	}
	switch {
	case arg == "~":
		return path.Clean(home), true
	case strings.HasPrefix(arg, "~/"):
		return path.Join(home, arg[2:]), true
	case arg == "-" && g.words[0] == "cd":
		return s.Prev, s.Prev != ""
	case arg == "" || strings.HasPrefix(arg, "~") || strings.HasPrefix(arg, "-") || strings.HasPrefix(arg, "+"):
		return "", false
	case path.IsAbs(arg):
		return path.Clean(arg), true
	}
	return path.Join(s.Cwd, arg), s.Cwd != ""
}

// parse splits a line into its simple commands. subshell reports parentheses; ok
// is false when a quote or an escape is left open.
func parse(line string) (segs []segment, subshell, ok bool) {
	var (
		cur    segment
		word   strings.Builder
		inWord bool
		quote  rune
	)
	endWord := func() {
		if inWord {
			cur.words = append(cur.words, word.String())
			word.Reset()
			inWord = false
		}
	}
	endSegment := func(op string) {
		endWord()
		cur.apart = cur.apart || op == "|" || op == "&"
		if len(cur.words) > 0 {
			segs = append(segs, cur)
		}
		cur = segment{op: op, apart: op == "|"}
	}
	r := []rune(line)
	at := func(i int) rune {
		if i < 0 || i >= len(r) {
			return 0
		}
		return r[i]
	}
	for i := 0; i < len(r); i++ {
		c := r[i]
		switch {
		case quote == '\'':
			if c == quote {
				quote = 0
			} else {
				word.WriteRune(c)
			}
		case c == '\\':
			if i+1 == len(r) {
				return nil, false, false
			}
			if quote == '"' && !strings.ContainsRune("\"\\$`", at(i+1)) {
				word.WriteRune(c)
				continue
			}
			i++
			word.WriteRune(r[i])
			inWord = true
		case c == '$' || c == '`':
			cur.opaque = true
			word.WriteRune(c)
			inWord = true
		case quote == '"':
			if c == quote {
				quote = 0
			} else {
				word.WriteRune(c)
			}
		case c == '\'' || c == '"':
			quote, inWord = c, true
		case c == ' ' || c == '\t':
			endWord()
		case c == '#' && !inWord:
			endSegment("")
			return segs, subshell, true
		case c == ';':
			endSegment(";")
		case c == '&' && at(i-1) != '>' && at(i-1) != '<' && at(i+1) != '>':
			if at(i+1) == '&' {
				i++
				endSegment("&&")
			} else {
				endSegment("&")
			}
		case c == '|':
			if at(i+1) == '|' {
				i++
				endSegment("||")
			} else {
				endSegment("|")
			}
		case c == '(' || c == ')':
			subshell = true
			endWord()
		default:
			if strings.ContainsRune("<>*?[{&", c) {
				cur.opaque = true
			}
			word.WriteRune(c)
			inWord = true
		}
	}
	if quote != 0 {
		return nil, false, false
	}
	endSegment("")
	return segs, subshell, true
}
