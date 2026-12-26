package main

import (
	"fmt"
	"path/filepath"
	"strings"
)

// localName turns a name chosen by the server into one Windows treats as a
// single plain file name. Characters that would address another place (a path
// separator, a drive or stream colon) or that Windows rejects become "_".
func localName(name string) (string, error) {
	if name == "" || name == "." || name == ".." {
		return "", fmt.Errorf("%q is not a file name", name)
	}
	n := strings.Map(func(r rune) rune {
		if r < 0x20 || strings.ContainsRune(`<>:"/\|?*`, r) {
			return '_'
		}
		return r
	}, name)
	// Windows drops trailing dots and spaces, which would alias another file.
	if trimmed := strings.TrimRight(n, ". "); trimmed != n {
		n = trimmed + strings.Repeat("_", len(n)-len(trimmed))
	}
	if reservedName(n) {
		n = "_" + n
	}
	return n, nil
}

// reservedName reports the DOS device names, which stay devices with any
// extension attached ("NUL.txt").
func reservedName(n string) bool {
	stem, _, _ := strings.Cut(n, ".")
	stem = strings.ToUpper(strings.TrimRight(stem, " "))
	switch stem {
	case "CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$":
		return true
	}
	for _, p := range []string{"COM", "LPT"} {
		if rest, ok := strings.CutPrefix(stem, p); ok && len([]rune(rest)) == 1 && strings.Contains("0123456789¹²³", rest) {
			return true
		}
	}
	return false
}

// localTreePath maps a slash-separated path relative to a remote folder to a
// path below root, whatever the server put in the names.
func localTreePath(root, rel string) (string, error) {
	if rel == "." {
		return root, nil
	}
	parts := strings.Split(rel, "/")
	for i, p := range parts {
		n, err := localName(p)
		if err != nil {
			return "", err
		}
		parts[i] = n
	}
	local := filepath.Join(parts...)
	if !filepath.IsLocal(local) {
		return "", fmt.Errorf("%q leaves the download folder", rel)
	}
	return filepath.Join(root, local), nil
}
