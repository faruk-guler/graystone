package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"strings"
	"unicode/utf8"

	"graystone/internal/sftpclient"
)

// maxEditFileBytes caps what the editor will load. Anything larger is almost
// certainly a log, an image or an archive.
const maxEditFileBytes = 1 << 20 // 1 MiB

// FileContent is the editor's read payload.
type FileContent struct {
	Path    string `json:"path"`
	Content string `json:"content"`
	Size    int64  `json:"size"`
	// ReadOnly is the reason the file cannot be edited without damaging it, or
	// "" when it can.
	ReadOnly string `json:"readOnly"`
	// EOL is "lf" or "crlf". The browser's text box only knows LF, so the save
	// has to put the original line endings back.
	EOL string `json:"eol"`
	// Rev identifies the bytes that were loaded; see WriteRemoteFile.
	Rev string `json:"rev"`
}

// SaveResult is the outcome of an editor save.
type SaveResult struct {
	// Conflict means nothing was written: the file on the server is no longer
	// the one that was loaded.
	Conflict bool   `json:"conflict"`
	Rev      string `json:"rev"`
}

func fileRev(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

// describeText reports a file's line ending and, when a round trip through the
// text box would change bytes the user never touched, why it is read-only.
func describeText(data []byte) (eol, readOnly string) {
	if bytes.IndexByte(data, 0) >= 0 {
		return "lf", "binary file"
	}
	if !utf8.Valid(data) {
		return "lf", "not UTF-8 text"
	}
	crlf := bytes.Count(data, []byte("\r\n"))
	cr, lf := bytes.Count(data, []byte("\r")), bytes.Count(data, []byte("\n"))
	switch {
	case cr == 0:
		return "lf", ""
	case cr == crlf && lf == crlf:
		return "crlf", ""
	}
	return "lf", "mixed line endings"
}

// encodeText rebuilds the file bytes from the text box contents.
func encodeText(content, eol string) []byte {
	content = strings.ReplaceAll(content, "\r\n", "\n")
	if eol == "crlf" {
		content = strings.ReplaceAll(content, "\n", "\r\n")
	}
	return []byte(content)
}

// ReadRemoteFile loads a file's contents for the editor. A file over the size
// cap or a directory is refused with an error the UI shows directly.
func (a *App) ReadRemoteFile(sid, p string) (FileContent, error) {
	sc, err := a.sftpFor(sid)
	if err != nil {
		return FileContent{}, err
	}
	data, err := sc.ReadFile(p, maxEditFileBytes)
	if err != nil {
		return FileContent{}, err
	}
	eol, readOnly := describeText(data)
	return FileContent{Path: p, Content: string(data), Size: int64(len(data)), ReadOnly: readOnly, EOL: eol, Rev: fileRev(data)}, nil
}

// WriteRemoteFile saves the editor's text over the remote file. rev is the
// revision that was loaded: if the server holds something else by now, nothing
// is written and a conflict is reported. An empty rev overwrites regardless.
func (a *App) WriteRemoteFile(sid, p, content, eol, rev string) (SaveResult, error) {
	sc, err := a.sftpFor(sid)
	if err != nil {
		return SaveResult{}, err
	}
	res, err := saveText(sc, p, content, eol, rev)
	if err == nil && !res.Conflict {
		a.log("saved %s (%d bytes of text)", p, len(content))
	}
	return res, err
}

func saveText(sc *sftpclient.Client, p, content, eol, rev string) (SaveResult, error) {
	if rev != "" {
		fi, serr := sc.Stat(p)
		switch {
		case errors.Is(serr, os.ErrNotExist):
			return SaveResult{Conflict: true}, nil
		case serr != nil:
			return SaveResult{}, serr
		case fi.Size > maxEditFileBytes:
			return SaveResult{Conflict: true}, nil
		}
		current, rerr := sc.ReadFile(p, maxEditFileBytes)
		if rerr != nil {
			return SaveResult{}, fmt.Errorf("check for changes: %w", rerr)
		}
		if fileRev(current) != rev {
			return SaveResult{Conflict: true}, nil
		}
	}
	data := encodeText(content, eol)
	if err := sc.WriteFile(p, data); err != nil {
		return SaveResult{}, err
	}
	return SaveResult{Rev: fileRev(data)}, nil
}
