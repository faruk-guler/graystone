package main

import (
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"strings"

	"github.com/pkg/sftp"
	"github.com/wailsapp/wails/v2/pkg/runtime"

	"graystone/internal/sftpclient"
	"graystone/internal/transfer"
)

// maxConcurrentTransfers bounds how many files move at once in the queue.
const maxConcurrentTransfers = 2

// maxDownloadFiles caps a folder transfer, so pointing it at /usr fails with a message
// instead of queueing tens of thousands of files.
const maxDownloadFiles = 2000

// QueueItem is the frontend view of a transfer with progress/speed/ETA.
type QueueItem struct {
	ID          int    `json:"id"`
	Name        string `json:"name"`
	Direction   string `json:"direction"`
	Status      string `json:"status"`
	Progress    int    `json:"progress"`
	Speed       string `json:"speed"`
	ETA         string `json:"eta"`
	Transferred string `json:"transferred"`
	Total       string `json:"total"`
	Error       string `json:"error"`
	// Batch groups the rows one action queued, 0 for a single file. BatchLabel names
	// the group in its summary line.
	Batch      int    `json:"batch"`
	BatchLabel string `json:"batchLabel"`
}

// emitQueueProgress builds the callback the transfer queue rings when something
// moved. It names only the session; the UI fetches the rows if it shows them.
func (a *App) emitQueueProgress(sid string) func() {
	return func() { a.emit("queue:progress", sid) }
}

// Upload picks a local file and queues it. policy says what happens if the remote file
// exists.
func (a *App) Upload(sid, remoteDir, policy string) error {
	local, err := runtime.OpenFileDialog(a.ctx, runtime.OpenDialogOptions{Title: "Select file to upload"})
	if err != nil || local == "" {
		return err
	}
	q, err := a.queueFor(sid)
	if err != nil {
		return err
	}
	sc, err := a.sftpFor(sid)
	if err != nil {
		return err
	}
	remote := joinRemote(remoteDir, filepath.Base(local))
	dest, ok := q.RemoteDest(sc.Raw(), local, remote, transfer.ParsePolicy(policy))
	if !ok {
		q.AddSkipped(transfer.Upload, local, remote, "already there (skip policy)")
		a.log("upload skipped (exists): %s", remote)
		return nil
	}
	q.AddUpload(local, dest)
	a.log("upload queued: %s -> %s", local, dest)
	return nil
}

// Download asks where to save remotePath and queues the download.
func (a *App) Download(sid, remotePath, policy string) error {
	suggested, err := localName(path.Base(remotePath))
	if err != nil {
		return err
	}
	dest, err := runtime.SaveFileDialog(a.ctx, runtime.SaveDialogOptions{Title: "Save file as", DefaultFilename: suggested})
	if err != nil || dest == "" {
		return err
	}
	q, err := a.queueFor(sid)
	if err != nil {
		return err
	}
	dest, ok := q.LocalDest(remotePath, dest, transfer.ParsePolicy(policy))
	if !ok {
		q.AddSkipped(transfer.Download, "", remotePath, "already there (skip policy)")
		a.log("download skipped (exists): %s", dest)
		return nil
	}
	q.AddDownload(remotePath, dest)
	a.log("download queued: %s -> %s", remotePath, dest)
	return nil
}

// DownloadDir picks a local folder and mirrors remotePath into a subfolder of it.
func (a *App) DownloadDir(sid, remotePath, policy string) error {
	destRoot, err := runtime.OpenDirectoryDialog(a.ctx, runtime.OpenDialogOptions{Title: "Save folder to"})
	if err != nil || destRoot == "" {
		return err
	}
	base := strings.TrimRight(remotePath, "/")
	if base == "" {
		return fmt.Errorf("downloading the filesystem root is not supported")
	}
	sc, err := a.sftpFor(sid)
	if err != nil {
		return err
	}
	paths, dirs, err := sc.WalkTree(base, maxDownloadFiles)
	if err != nil {
		return err
	}
	q, err := a.queueFor(sid)
	if err != nil {
		return err
	}
	pol := transfer.ParsePolicy(policy)
	// One batch, so the folder gets one summary line.
	q.BeginBatch("Download folder " + path.Base(base))
	defer q.EndBatch()
	mirrorRoot, err := localTreePath(destRoot, path.Base(base))
	if err != nil {
		return err
	}
	// Empty directories are mirrored too.
	for _, relDir := range dirs {
		dir, err := localTreePath(mirrorRoot, relDir)
		if err != nil {
			return err
		}
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return err
		}
	}
	queued := 0
	var skips []skipEntry
	for _, p := range paths {
		rel := strings.TrimPrefix(p, base+"/")
		dest, perr := localTreePath(mirrorRoot, rel)
		if perr != nil {
			skips = append(skips, skipEntry{path: p, reason: perr.Error()})
			continue
		}
		var ok bool
		if dest, ok = q.LocalDest(p, dest, pol); !ok {
			skips = append(skips, skipEntry{path: p, reason: "already there (skip policy)"})
			continue
		}
		q.AddDownload(p, dest)
		queued++
	}
	addSkipRows(q, transfer.Download, skips)
	a.log("download folder queued: %s (%d/%d files, %d dirs, %d skipped) -> %s", base, queued, len(paths), len(dirs), len(skips), destRoot)
	return nil
}

// UploadDir picks a local folder and queues every file in it.
func (a *App) UploadDir(sid, remoteDir, policy string) error {
	root, err := runtime.OpenDirectoryDialog(a.ctx, runtime.OpenDialogOptions{Title: "Select folder to upload"})
	if err != nil || root == "" {
		return err
	}
	q, err := a.queueFor(sid)
	if err != nil {
		return err
	}
	sc, err := a.sftpFor(sid)
	if err != nil {
		return err
	}
	q.BeginBatch("Upload folder " + filepath.Base(root))
	defer q.EndBatch()
	queued, skips, err := queueLocalTree(q, sc, transfer.ParsePolicy(policy), root, remoteDir)
	addSkipRows(q, transfer.Upload, skips)
	if err != nil {
		return err
	}
	a.log("upload folder queued: %s (%d files, %d skipped) -> %s", root, queued, len(skips), strings.TrimRight(remoteDir, "/")+"/"+filepath.Base(root))
	return nil
}

// UploadPaths queues files and folders dropped onto the file pane. Each path is judged
// on its own, so one bad entry does not stop the rest.
func (a *App) UploadPaths(sid, remoteDir, policy string, paths []string) error {
	if len(paths) == 0 {
		return fmt.Errorf("nothing was dropped")
	}
	q, err := a.queueFor(sid)
	if err != nil {
		return err
	}
	sc, err := a.sftpFor(sid)
	if err != nil {
		return err
	}
	pol := transfer.ParsePolicy(policy)
	q.BeginBatch(fmt.Sprintf("Drop %d item(s)", len(paths)))
	defer q.EndBatch()
	queued, refused, skipped := 0, 0, 0
	for _, p := range paths {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		// A webview can hand over anything, so this is checked.
		if !filepath.IsAbs(p) {
			refused++
			a.log("upload refused: %s is not an absolute local path", p)
			continue
		}
		fi, serr := os.Stat(p)
		if serr != nil {
			refused++
			a.log("upload refused: %s: %v", p, serr)
			continue
		}
		if fi.IsDir() {
			n, skips, terr := queueLocalTree(q, sc, pol, p, remoteDir)
			addSkipRows(q, transfer.Upload, skips)
			skipped += len(skips)
			if terr != nil {
				refused++
				a.log("upload refused: %s: %v", p, terr)
				continue
			}
			queued += n
			continue
		}
		dest, ok := q.RemoteDest(sc.Raw(), p, joinRemote(remoteDir, filepath.Base(p)), pol)
		if !ok {
			skipped++
			q.AddSkipped(transfer.Upload, p, dest, "already there (skip policy)")
			continue
		}
		q.AddUpload(p, dest)
		queued++
	}
	a.log("drop queued: %d file(s), %d skipped, %d refused -> %s", queued, skipped, refused, remoteDir)
	if queued == 0 {
		if refused > 0 {
			return fmt.Errorf("nothing in the drop could be uploaded")
		}
		return fmt.Errorf("nothing to upload")
	}
	return nil
}

// skipEntry is a path a folder copy left out, with the reason its row shows.
type skipEntry struct {
	path   string
	reason string
}

// skipRowLimit bounds the skip rows of one folder copy; the rest become one row.
const skipRowLimit = 200

// addSkipRows lists what was left out, so the summary matches what the user picked.
func addSkipRows(q *transfer.TransferQueue, d transfer.TransferDirection, skips []skipEntry) {
	if len(skips) == 0 {
		return
	}
	shown := skips
	if len(shown) > skipRowLimit {
		shown = shown[:skipRowLimit]
	}
	for _, s := range shown {
		if d == transfer.Upload {
			q.AddSkipped(d, s.path, "", s.reason)
		} else {
			q.AddSkipped(d, "", s.path, s.reason)
		}
	}
	if extra := len(skips) - len(shown); extra > 0 {
		q.AddSkipped(d, "", "", fmt.Sprintf("and %d more", extra))
	}
}

// queueLocalTree mirrors the local folder root into remoteDir, empty folders included,
// and queues its files. It returns how many it queued and what it left out.
func queueLocalTree(q *transfer.TransferQueue, sc *sftpclient.Client, pol transfer.ConflictPolicy, root, remoteDir string) (int, []skipEntry, error) {
	var files []string
	// Every directory below root, so empty ones are created too.
	var subDirs []string
	var skips []skipEntry
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			if d != nil && d.IsDir() {
				skips = append(skips, skipEntry{path: p, reason: "unreadable folder"})
				return filepath.SkipDir
			}
			skips = append(skips, skipEntry{path: p, reason: "unreadable"})
			return nil
		}
		if d.IsDir() {
			// Skip symlinks-to-directories (same rule as files below).
			if d.Type()&os.ModeSymlink != 0 {
				skips = append(skips, skipEntry{path: p, reason: "symbolic link"})
				return filepath.SkipDir
			}
			if p != root {
				subDirs = append(subDirs, p)
			}
			return nil
		}
		// Links could form loops, and a linked file's size is not that of its contents.
		if d.Type()&os.ModeSymlink != 0 {
			skips = append(skips, skipEntry{path: p, reason: "symbolic link"})
			return nil
		}
		if len(files) >= maxDownloadFiles {
			return fmt.Errorf("folder has more than %d files; pick a smaller one", maxDownloadFiles)
		}
		files = append(files, p)
		return nil
	})
	if err != nil {
		return 0, skips, err
	}
	if len(files) == 0 && len(subDirs) == 0 {
		if len(skips) > 0 {
			// "No files" would be wrong about a folder that visibly is not empty.
			return 0, skips, fmt.Errorf("%s holds only links or unreadable entries", root)
		}
		return 0, skips, fmt.Errorf("no files under %s", root)
	}

	base := strings.TrimRight(remoteDir, "/") + "/" + filepath.Base(root)
	// MkdirAll accepts a directory that exists.
	dirs := make(map[string]bool, len(files)+len(subDirs))
	for _, p := range files {
		rel, rerr := filepath.Rel(root, filepath.Dir(p))
		if rerr != nil {
			return 0, skips, rerr
		}
		dirs[strings.TrimRight(path.Join(base, filepath.ToSlash(rel)), "/")] = true
	}
	for _, p := range subDirs {
		rel, rerr := filepath.Rel(root, p)
		if rerr != nil {
			return 0, skips, rerr
		}
		dirs[strings.TrimRight(path.Join(base, filepath.ToSlash(rel)), "/")] = true
	}
	for d := range dirs {
		if err := sc.MkdirAll(d); err != nil {
			return 0, skips, err
		}
	}
	queued := 0
	for _, p := range files {
		rel, rerr := filepath.Rel(root, p)
		if rerr != nil {
			return queued, skips, rerr
		}
		dest, ok := q.RemoteDest(sc.Raw(), p, path.Join(base, filepath.ToSlash(rel)), pol)
		if !ok {
			skips = append(skips, skipEntry{path: p, reason: "already there (skip policy)"})
			continue
		}
		q.AddUpload(p, dest)
		queued++
	}
	return queued, skips, nil
}

// queueOf returns the queue a session already has, or nil.
func (a *App) queueOf(sid string) *transfer.TransferQueue {
	a.mu.Lock()
	defer a.mu.Unlock()
	if s, ok := a.sessions[sid]; ok {
		return s.queue
	}
	return nil
}

// QueueList returns the transfer queue for a session with computed metrics.
func (a *App) QueueList(sid string) ([]QueueItem, error) {
	q := a.queueOf(sid)
	if q == nil {
		return []QueueItem{}, nil
	}
	out := []QueueItem{}
	for _, it := range q.GetItems() {
		dir := "download"
		if it.Direction == transfer.Upload {
			dir = "upload"
		}
		out = append(out, QueueItem{
			ID: it.ID, Name: it.FileName, Direction: dir, Status: it.Status.String(),
			Progress: it.Progress(), Speed: transfer.FormatSpeed(it.Speed()), ETA: it.ETA(),
			Transferred: transfer.FormatSize(it.TransferBytes), Total: transfer.FormatSize(it.TotalBytes), Error: it.ErrorMsg,
			Batch: it.Batch, BatchLabel: q.BatchLabel(it.Batch),
		})
	}
	return out, nil
}

// QueueCancel cancels a queued/in-progress transfer.
func (a *App) QueueCancel(sid string, id int) error {
	q := a.queueOf(sid)
	if q == nil {
		return fmt.Errorf("no session")
	}
	q.CancelItem(id)
	return nil
}

// QueuePause stops a transfer at the next chunk; QueueResume continues from there.
func (a *App) QueuePause(sid string, id int) error {
	q := a.queueOf(sid)
	if q == nil {
		return fmt.Errorf("no session")
	}
	q.PauseItem(id)
	return nil
}

// QueueResume re-queues a paused transfer from where it stopped.
func (a *App) QueueResume(sid string, id int) error {
	q := a.queueOf(sid)
	if q == nil {
		return fmt.Errorf("no session")
	}
	q.ResumeItem(id)
	return nil
}

// QueueClear removes completed/failed/cancelled items from the queue.
func (a *App) QueueClear(sid string) error {
	q := a.queueOf(sid)
	if q == nil {
		return nil
	}
	q.ClearCompleted()
	return nil
}

// bindQueue lets q work over the connection of s and report to its tab.
func (a *App) bindQueue(q *transfer.TransferQueue, s *appSession) {
	q.SetClientSource(func() (*sftp.Client, error) {
		c, err := s.Ctrl.SFTP()
		if err != nil {
			return nil, err
		}
		return c.Raw(), nil
	})
	// The queue limits how often it calls this.
	q.SetOnProgress(a.emitQueueProgress(s.ID))
}

// queueFor lazily builds a transfer queue bound to the session's SFTP client.
func (a *App) queueFor(sid string) (*transfer.TransferQueue, error) {
	a.mu.Lock()
	s, ok := a.sessions[sid]
	var q *transfer.TransferQueue
	if ok {
		q = s.queue
	}
	a.mu.Unlock()
	if !ok {
		return nil, fmt.Errorf("no session %s", sid)
	}
	if q != nil {
		return q, nil
	}
	// A network round trip, so a.mu must not be held.
	sc, err := s.Ctrl.SFTP()
	if err != nil {
		return nil, err
	}
	built := transfer.NewTransferQueue(sc.Raw(), maxConcurrentTransfers)
	a.bindQueue(built, s)
	a.mu.Lock()
	if s.queue == nil {
		s.queue = built
	}
	// Another call may have been first; both then share its queue.
	q = s.queue
	a.mu.Unlock()
	return q, nil
}
