package transfer

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"math"
	"net"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/pkg/sftp"

	"graystone/internal/remotefile"
)

// TransferDirection indicates upload or download
type TransferDirection int

const (
	Download TransferDirection = iota
	Upload
)

// TransferStatus represents the state of a transfer item
type TransferStatus int

const (
	StatusPending TransferStatus = iota
	StatusInProgress
	StatusPaused
	StatusCompleted
	StatusFailed
	StatusCancelled
	// StatusSkipped is a row that will not be copied: a symbolic link in a folder, or a
	// file the conflict policy left alone. It lets the batch summary count it.
	StatusSkipped
)

func (s TransferStatus) String() string {
	switch s {
	case StatusPending:
		return "Pending"
	case StatusInProgress:
		return "Transferring"
	case StatusPaused:
		return "Paused"
	case StatusCompleted:
		return "Completed"
	case StatusFailed:
		return "Failed"
	case StatusCancelled:
		return "Cancelled"
	case StatusSkipped:
		return "Skipped"
	}
	return "Unknown"
}

// errPaused stops a pump goroutine at the next chunk boundary when the user
// pauses a running transfer. It is deliberately not a failure: the byte counter
// stays where the copy stopped, and ResumeItem continues from that offset.
var errPaused = errors.New("paused")

// copyChunkSize is how much is read and written at once. pkg/sftp splits it into 32 KB
// packets that travel at the same time (for writes see sftpclient.New). A pause waits
// for at most one chunk. A var for the tests.
var copyChunkSize = 256 * 1024

// Retry tuning, vars for the tests. After a brief link failure a transfer continues
// where it stopped.
var (
	maxTransferRetries   = 3               // total attempts per transfer
	transferRetryBackoff = 1 * time.Second // doubled per attempt
)

// verifySize compares the final length with the expected one, so a short file is never
// reported as completed.
func verifySize(what string, got, want int64) error {
	if got != want {
		return fmt.Errorf("%s is %d bytes, expected %d", what, got, want)
	}
	return nil
}

// isTransient tells whether another attempt can help: yes after a reset, a timeout or a
// dead channel, no for a permission, a missing file or a full disk. Cancel and pause
// are never transient.
func isTransient(item *TransferItem, err error) bool {
	if err == nil || errors.Is(err, errPaused) {
		return false
	}
	if item != nil {
		select {
		case <-item.cancel:
			return false
		default:
		}
	}
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) || errors.Is(err, sftp.ErrSSHFxConnectionLost) {
		return true
	}
	// A local file error (a full disk, a missing folder) also looks like a
	// net.Error, because that is how the system error type is built.
	var pe *fs.PathError
	if errors.As(err, &pe) {
		return false
	}
	var ne net.Error
	if errors.As(err, &ne) {
		return true
	}
	switch strings.ToLower(err.Error()) {
	case "cancelled", "canceled":
		return false
	}
	msg := strings.ToLower(err.Error())
	for _, m := range []string{
		"connection reset",
		"connection aborted",
		"connection refused",
		"broken pipe",
		"connection lost",
		"eof",
		"use of closed",
		"ssh: channel",
		"ssh: connect",
	} {
		if strings.Contains(msg, m) {
			return true
		}
	}
	return false
}

// sleepInterruptible waits out the backoff unless the item is cancelled (or
// paused - the pump that resumes the row owns the next attempt) in between.
func (q *TransferQueue) sleepInterruptible(item *TransferItem, d time.Duration) {
	deadline := time.Now().Add(d)
	for {
		if itemCancelled(item) || q.isPaused(item) {
			return
		}
		remaining := time.Until(deadline)
		if remaining <= 0 {
			return
		}
		if remaining > 100*time.Millisecond {
			remaining = 100 * time.Millisecond
		}
		select {
		case <-item.cancel:
			return
		case <-time.After(remaining):
		}
	}
}

// retryTransfer runs a copy and repeats it while the failure looks transient. Every
// attempt checks the real lengths before it continues. The partial file is kept until
// the transfer finally fails.
func (q *TransferQueue) retryTransfer(item *TransferItem, client *sftp.Client, do func(*sftp.Client, *TransferItem) error) error {
	backoff := transferRetryBackoff
	var err error
	for attempt := 1; attempt <= maxTransferRetries; attempt++ {
		err = do(client, item)
		if err == nil || errors.Is(err, errPaused) || itemCancelled(item) || !isTransient(item, err) {
			return err
		}
		if attempt < maxTransferRetries {
			q.sleepInterruptible(item, backoff)
			backoff *= 2
			select {
			case <-item.cancel:
				return err
			default:
			}
			if q.isPaused(item) {
				return errPaused
			}
			fresh, cerr := q.refreshClient(client)
			if cerr != nil {
				return fmt.Errorf("%w (%v)", err, cerr)
			}
			client = fresh
		}
	}
	return fmt.Errorf("%w (after %d attempts)", err, maxTransferRetries)
}

func itemCancelled(item *TransferItem) bool {
	select {
	case <-item.cancel:
		return true
	default:
		return false
	}
}

// ConflictPolicy says what happens when the destination exists. ParsePolicy reads it;
// an unknown value means Overwrite.
type ConflictPolicy int

const (
	Overwrite ConflictPolicy = iota
	Rename
	Skip
)

// ParsePolicy maps the frontend's "overwrite"/"rename"/"skip" strings.
func ParsePolicy(s string) ConflictPolicy {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "rename":
		return Rename
	case "skip":
		return Skip
	default:
		return Overwrite
	}
}

// SplitExt separates a file name into stem and extension for renaming:
// "archive.tar.gz" splits as "archive.tar" + ".gz" (only the last dot),
// ".hidden" has no stem-dot to cut on and stays whole.
func SplitExt(name string) (stem, ext string) {
	i := strings.LastIndex(name, ".")
	if i <= 0 {
		return name, ""
	}
	return name[:i], name[i:]
}

// UniqueLocalPath returns dest if it is free, or else "name (1).ext", "name (2).ext"
// and so on. exists is a parameter so the remote side can use it too.
func UniqueLocalPath(dest string, exists func(string) bool) string {
	if !exists(dest) {
		return dest
	}
	dir, base := filepath.Dir(dest), filepath.Base(dest)
	stem, ext := SplitExt(base)
	for i := 1; i <= 1000; i++ {
		cand := filepath.Join(dir, fmt.Sprintf("%s (%d)%s", stem, i, ext))
		if !exists(cand) {
			return cand
		}
	}
	return dest
}

// UniqueRemotePath is the rename chain for a remote (slash-separated)
// destination, sharing SplitExt and the " (n)" shape with the local side.
func UniqueRemotePath(dest string, exists func(string) bool) string {
	if !exists(dest) {
		return dest
	}
	dir, base := path.Dir(dest), path.Base(dest)
	stem, ext := SplitExt(base)
	for i := 1; i <= 1000; i++ {
		cand := path.Join(dir, fmt.Sprintf("%s (%d)%s", stem, i, ext))
		if !exists(cand) {
			return cand
		}
	}
	return dest
}

// LocalDestDecision applies a policy to a local destination: it returns the
// path to transfer to and whether the row should be queued at all (false is
// the Skip outcome). Overwrite keeps the path exactly as chosen.
func LocalDestDecision(dest string, policy ConflictPolicy) (string, bool) {
	switch policy {
	case Skip:
		if _, err := os.Stat(dest); err == nil {
			return dest, false
		}
	case Rename:
		return UniqueLocalPath(dest, func(p string) bool { _, err := os.Stat(p); return err == nil }), true
	}
	return dest, true
}

// RemoteExists is the stat half the conflict decisions need, narrowed to a
// function so the caller injects the session's client and tests can stub it.
func RemoteExists(c *sftp.Client, p string) bool {
	_, err := c.Stat(p)
	return err == nil
}

// LocalDest applies the conflict policy to a download destination, counting the
// files this queue is about to write as well as the ones already on disk.
func (q *TransferQueue) LocalDest(remotePath, dest string, policy ConflictPolicy) (string, bool) {
	taken := func(p string) bool { return q.claimed(Download, remotePath, p) }
	if !taken(dest) {
		if policy != Rename {
			return LocalDestDecision(dest, policy)
		}
	} else if policy == Skip {
		return dest, false
	}
	return UniqueLocalPath(dest, func(p string) bool {
		_, err := os.Stat(p)
		return err == nil || taken(p)
	}), true
}

// RemoteDest is LocalDest for an upload destination.
func (q *TransferQueue) RemoteDest(c *sftp.Client, localPath, dest string, policy ConflictPolicy) (string, bool) {
	taken := func(p string) bool { return q.claimed(Upload, localPath, p) }
	if !taken(dest) {
		switch policy {
		case Overwrite:
			return dest, true
		case Skip:
			return dest, !RemoteExists(c, dest)
		}
	} else if policy == Skip {
		return dest, false
	}
	return UniqueRemotePath(dest, func(p string) bool { return RemoteExists(c, p) || taken(p) }), true
}

// claimed reports whether a different source already owns dest: a row still on
// its way there, or one that the batch being queued has just finished. Without
// it two files of the same name in one drop would silently overwrite each other.
func (q *TransferQueue) claimed(d TransferDirection, source, dest string) bool {
	q.mu.Lock()
	defer q.mu.Unlock()
	for _, it := range q.items {
		if it.Direction != d {
			continue
		}
		switch it.Status {
		case StatusPending, StatusInProgress, StatusPaused:
		case StatusCompleted:
			if q.curBatch == 0 || it.Batch != q.curBatch {
				continue
			}
		default:
			continue
		}
		from, to := it.LocalPath, it.RemotePath
		if d == Download {
			from, to = to, from
		}
		if from == source {
			continue
		}
		// Windows file names ignore case, so "README" and "readme" are one file.
		if to == dest || (d == Download && runtime.GOOS == "windows" && strings.EqualFold(to, dest)) {
			return true
		}
	}
	return false
}

// TransferItem represents a single file transfer
type TransferItem struct {
	ID            int               `json:"id"`
	FileName      string            `json:"name"`
	RemotePath    string            `json:"remote_path"`
	LocalPath     string            `json:"local_path"`
	Direction     TransferDirection `json:"direction"`
	TotalBytes    int64             `json:"total_bytes"`
	TransferBytes int64             `json:"transfer_bytes"`
	Status        TransferStatus    `json:"status"`
	Error         error             `json:"-"`
	ErrorMsg      string            `json:"error"`
	StartTime     string            `json:"start_time"`
	EndTime       string            `json:"end_time"`
	// Batch groups the rows one action queued - a folder copy, a drop of several
	// files - so the UI can report "12 copied, 2 skipped, 1 failed" when the group
	// settles instead of leaving the user to count rows. 0 means "not batched".
	Batch  int           `json:"batch"`
	cancel chan struct{} `json:"-"`
	// cancelled records that the cancel channel was already closed, so a second
	// CancelItem on the same running item cannot panic on a double close.
	cancelled bool
	// running records that a pump goroutine is inside this item's copy loop. A
	// paused item must not be picked up again until that goroutine has left,
	// otherwise two writers would race on the same file offsets.
	running bool
	// held marks a row that waits for the server to be connected again.
	held bool
	// srcSize and srcMod record the source file as the attempt that started this
	// row saw it, so a resumed copy can tell whether the bytes it already carried
	// still belong to that file. Bookkeeping, not UI data.
	srcSize int64     `json:"-"`
	srcMod  time.Time `json:"-"`
	// The bytes go to a temporary file that replaces the destination only when
	// complete, so a failed copy never costs the user the file that was there.
	// partLocal serves downloads, replace uploads; both are empty until the first
	// attempt.
	partLocal string
	replace   *remotefile.Replacement
	// rateAt and rateFrom are when the current attempt began to copy, and at which
	// byte: what an earlier attempt moved must not count towards the speed.
	rateAt   time.Time
	rateFrom int64
}

// discardPart drops what an abandoned copy left behind. The destination is not
// touched. The caller must know that no pump is writing to the item.
func (t *TransferItem) discardPart() {
	if t.partLocal != "" {
		_ = os.Remove(t.partLocal)
		t.partLocal = ""
	}
	if t.replace != nil {
		t.replace.Discard()
		t.replace = nil
	}
}

// Progress returns the transfer progress as a percentage (0-100)
func (t *TransferItem) Progress() int {
	if t.TotalBytes == 0 {
		return 0
	}
	return int(t.TransferBytes * 100 / t.TotalBytes)
}

// Speed returns the speed of the current attempt in bytes per second.
func (t *TransferItem) Speed() int64 {
	moved := t.TransferBytes - t.rateFrom
	elapsed := time.Since(t.rateAt).Seconds()
	if t.rateAt.IsZero() || moved <= 0 || elapsed <= 0 {
		return 0
	}
	return int64(float64(moved) / elapsed)
}

// ETA returns estimated time remaining
func (t *TransferItem) ETA() string {
	speed := t.Speed()
	if speed == 0 {
		return "∞"
	}
	remaining := t.TotalBytes - t.TransferBytes
	seconds := remaining / speed
	if seconds < 60 {
		return fmt.Sprintf("%ds", seconds)
	} else if seconds < 3600 {
		return fmt.Sprintf("%dm %ds", seconds/60, seconds%60)
	}
	return fmt.Sprintf("%dh %dm", seconds/3600, (seconds%3600)/60)
}

// FormatSize formats bytes into human-readable string
func FormatSize(bytes int64) string {
	const (
		KB = 1024
		MB = KB * 1024
		GB = MB * 1024
	)
	switch {
	case bytes >= GB:
		return fmt.Sprintf("%.2f GB", float64(bytes)/float64(GB))
	case bytes >= MB:
		return fmt.Sprintf("%.2f MB", float64(bytes)/float64(MB))
	case bytes >= KB:
		return fmt.Sprintf("%.1f KB", float64(bytes)/float64(KB))
	default:
		return fmt.Sprintf("%d B", bytes)
	}
}

// FormatSpeed formats speed in bytes/sec to human readable
func FormatSpeed(bytesPerSec int64) string {
	return FormatSize(bytesPerSec) + "/s"
}

// TransferQueue copies files, a few at a time. The callback set with SetOnProgress is
// called at most once per progressCadence while bytes move.
type TransferQueue struct {
	mu      sync.Mutex
	items   []*TransferItem
	nextID  int
	maxConc int // max concurrent transfers
	active  int
	client  *sftp.Client
	// source hands out a working SFTP session for a retry; see SetClientSource.
	source func() (*sftp.Client, error)
	// workers counts the running worker goroutines, at most maxConc. Each copies one
	// file at a time.
	workers int
	// onProgress, lastProgress and the cadence gate are all guarded by mu.
	onProgress   func()
	lastProgress time.Time
	// Rows added between BeginBatch and EndBatch carry curBatch, which groups the files
	// of one folder. batchLabels names the groups. Guarded by mu.
	nextBatch   int
	curBatch    int
	batchLabels map[int]string
}

// startWorker ensures a drain loop exists to run the item the caller just made
// runnable. The caller must hold q.mu, so claiming the slot cannot race with a
// worker that is on its way out.
func (q *TransferQueue) startWorker() {
	if q.workers >= q.maxConc {
		return
	}
	q.workers++
	go q.processNext()
}

// progressCadence is the shortest time between two progress callbacks. A var for the
// tests.
var progressCadence = 600 * time.Millisecond

// SetOnProgress installs the callback that reports "the queue moved". Passing
// nil disables the rings again.
func (q *TransferQueue) SetOnProgress(fn func()) {
	q.mu.Lock()
	q.onProgress = fn
	q.mu.Unlock()
}

// notifyProgress calls the callback if enough time has passed. It does so outside the
// lock, so a slow listener cannot block the copy.
func (q *TransferQueue) notifyProgress() {
	q.ring(false)
}

// notifyProgressForced is for state changes the UI must see even 40 ms after
// the last ring: a five-second file whose finish waited out the window would
// otherwise sit on screen as "Transferring" until some later event rendered it.
func (q *TransferQueue) notifyProgressForced() {
	q.ring(true)
}

func (q *TransferQueue) ring(force bool) {
	q.mu.Lock()
	if q.onProgress == nil || (!force && time.Since(q.lastProgress) < progressCadence) {
		q.mu.Unlock()
		return
	}
	q.lastProgress = time.Now()
	fn := q.onProgress
	q.mu.Unlock()
	fn()
}

// NewTransferQueue creates a new transfer queue
func NewTransferQueue(client *sftp.Client, maxConcurrent int) *TransferQueue {
	return &TransferQueue{
		items:       make([]*TransferItem, 0),
		maxConc:     maxConcurrent,
		client:      client,
		batchLabels: map[int]string{},
	}
}

// SetClient replaces the SFTP client the queue copies through.
func (q *TransferQueue) SetClient(client *sftp.Client) {
	q.mu.Lock()
	defer q.mu.Unlock()
	q.client = client
}

// SetClientSource installs the function that supplies a live SFTP session when a
// transfer is retried. Without it a retry could only repeat itself over the
// session that has just died.
func (q *TransferQueue) SetClientSource(fn func() (*sftp.Client, error)) {
	q.mu.Lock()
	defer q.mu.Unlock()
	q.source = fn
}

// refreshClient returns the session the next attempt should use, and makes it
// the queue's own so the rows behind this one start on it too.
func (q *TransferQueue) refreshClient(current *sftp.Client) (*sftp.Client, error) {
	q.mu.Lock()
	source := q.source
	q.mu.Unlock()
	if source == nil {
		return current, nil
	}
	fresh, err := source()
	if err != nil {
		return nil, fmt.Errorf("reopen SFTP: %w", err)
	}
	q.SetClient(fresh)
	return fresh, nil
}

// AddDownload adds a download to the queue
func (q *TransferQueue) AddDownload(remotePath, localPath string) *TransferItem {
	q.mu.Lock()

	q.nextID++
	item := &TransferItem{
		ID:         q.nextID,
		FileName:   filepath.Base(remotePath),
		RemotePath: remotePath,
		LocalPath:  localPath,
		Direction:  Download,
		Status:     StatusPending,
		Batch:      q.curBatch,
		cancel:     make(chan struct{}),
	}

	q.items = append(q.items, item)
	q.startWorker()
	q.mu.Unlock()

	return item
}

// AddUpload adds an upload to the queue
func (q *TransferQueue) AddUpload(localPath, remotePath string) *TransferItem {
	q.mu.Lock()

	q.nextID++
	item := &TransferItem{
		ID:         q.nextID,
		FileName:   filepath.Base(localPath),
		RemotePath: remotePath,
		LocalPath:  localPath,
		Direction:  Upload,
		Status:     StatusPending,
		Batch:      q.curBatch,
		cancel:     make(chan struct{}),
	}

	q.items = append(q.items, item)
	q.startWorker()
	q.mu.Unlock()

	return item
}

// BeginBatch opens a group of rows and returns its id. The label is what the
// summary will name the group by ("Upload /var/log"). Everything added until
// EndBatch belongs to it; a folder copy is the reason it exists.
func (q *TransferQueue) BeginBatch(label string) int {
	q.mu.Lock()
	defer q.mu.Unlock()
	q.nextBatch++
	if q.batchLabels == nil {
		q.batchLabels = map[int]string{}
	}
	q.batchLabels[q.nextBatch] = label
	q.curBatch = q.nextBatch
	return q.nextBatch
}

// EndBatch closes the group BeginBatch opened. Rows already queued keep their
// stamp; later ones belong to no group until the next BeginBatch.
func (q *TransferQueue) EndBatch() {
	q.mu.Lock()
	q.curBatch = 0
	q.mu.Unlock()
}

// BatchLabel is the name BeginBatch gave a group; "" for the unbatched 0.
func (q *TransferQueue) BatchLabel(batch int) string {
	q.mu.Lock()
	defer q.mu.Unlock()
	return q.batchLabels[batch]
}

// AddSkipped adds a row for a file that will not be copied, so the user sees that it
// was left out. It is settled from the start.
func (q *TransferQueue) AddSkipped(d TransferDirection, localPath, remotePath, reason string) *TransferItem {
	q.mu.Lock()
	defer q.mu.Unlock()
	q.nextID++
	name := filepath.Base(localPath)
	if d == Download {
		name = filepath.Base(remotePath)
	}
	item := &TransferItem{
		ID:         q.nextID,
		FileName:   name,
		RemotePath: remotePath,
		LocalPath:  localPath,
		Direction:  d,
		Status:     StatusSkipped,
		ErrorMsg:   reason,
		Batch:      q.curBatch,
		EndTime:    time.Now().Format(time.RFC3339),
	}
	q.items = append(q.items, item)
	return item
}

// PauseItem stops a queued or running transfer. A pending row simply waits; a
// running one keeps the bytes it already moved, so ResumeItem does not restart
// the file. A row that already finished keeps its real status.
func (q *TransferQueue) PauseItem(id int) {
	q.mu.Lock()
	for _, item := range q.items {
		if item.ID != id {
			continue
		}
		switch item.Status {
		case StatusPending, StatusInProgress:
			item.Status = StatusPaused
		}
		break
	}
	q.mu.Unlock()
}

// ResumeItem puts a paused transfer back in line. If its pump goroutine has not
// noticed the pause yet, that goroutine carries on with the handles it already
// has open; otherwise a fresh pump reopens both sides at the saved offset.
func (q *TransferQueue) ResumeItem(id int) {
	q.mu.Lock()
	for _, item := range q.items {
		if item.ID != id {
			continue
		}
		if item.Status == StatusPaused {
			item.Status = StatusPending
			// If the old pump is still alive it owns this row and will pick it up
			// on its own next pass; starting a second one would race two writers
			// over the same file handles.
			if !item.running {
				q.startWorker()
			}
		}
		break
	}
	q.mu.Unlock()
}

// Hold stops the queue because the connection is lost, keeping what has already moved.
// It reports whether anything is left to do.
func (q *TransferQueue) Hold() bool {
	q.mu.Lock()
	defer q.mu.Unlock()
	left := false
	for _, item := range q.items {
		switch item.Status {
		case StatusPending, StatusInProgress:
			item.Status, item.held = StatusPaused, true
			left = true
		case StatusPaused:
			left = true
		}
	}
	return left
}

// Continue goes on over a new connection with what Hold stopped. Rows the user paused
// stay paused.
func (q *TransferQueue) Continue(client *sftp.Client) {
	// A copy that has not noticed the lost connection yet would end up as paused.
	for deadline := time.Now().Add(5 * time.Second); q.holdRunning() && time.Now().Before(deadline); {
		time.Sleep(50 * time.Millisecond)
	}
	q.mu.Lock()
	q.client = client
	for _, item := range q.items {
		if item.held && item.Status == StatusPaused {
			item.Status = StatusPending
			if !item.running {
				q.startWorker()
			}
		}
		item.held = false
	}
	q.mu.Unlock()
	q.notifyProgressForced()
}

func (q *TransferQueue) holdRunning() bool {
	q.mu.Lock()
	defer q.mu.Unlock()
	for _, item := range q.items {
		if item.held && item.running {
			return true
		}
	}
	return false
}

// isPaused asks the lock rather than the pointer: the pump and the UI poll both
// touch the same row.
func (q *TransferQueue) isPaused(item *TransferItem) bool {
	q.mu.Lock()
	defer q.mu.Unlock()
	return item.Status == StatusPaused
}

// bytesDone reads how much has really been moved, under the lock.
func (q *TransferQueue) bytesDone(item *TransferItem) int64 {
	q.mu.Lock()
	defer q.mu.Unlock()
	return item.TransferBytes
}

// setDone realigns the counter with the file that is actually on disk before a
// resumed copy decides where to continue.
func (q *TransferQueue) setDone(item *TransferItem, n int64) {
	q.mu.Lock()
	item.TransferBytes = n
	q.mu.Unlock()
}

// CancelItem cancels a queued or running transfer. It is idempotent, and an
// item that already finished keeps its real status - only pending and running
// transfers can be cancelled.
func (q *TransferQueue) CancelItem(id int) {
	q.mu.Lock()
	var abandoned *TransferItem

	for _, item := range q.items {
		if item.ID != id {
			continue
		}
		switch item.Status {
		case StatusPending, StatusInProgress, StatusPaused:
			// Close the cancel channel for both Pending and InProgress items so
			// that a transfer goroutine which picks up a just-cancelled Pending
			// item still receives the cancellation signal immediately.
			if !item.cancelled {
				item.cancelled = true
				close(item.cancel)
			}
			item.Status = StatusCancelled
			// A paused row has no pump left to clean up after it.
			if !item.running {
				abandoned = item
			}
		}
		break
	}
	q.mu.Unlock()
	if abandoned != nil {
		abandoned.discardPart()
	}
}

// ClearCompleted removes completed/failed/cancelled items
func (q *TransferQueue) ClearCompleted() {
	q.mu.Lock()

	var remaining []*TransferItem
	for _, item := range q.items {
		if item.Status == StatusPending || item.Status == StatusInProgress || item.Status == StatusPaused {
			remaining = append(remaining, item)
		}
	}
	q.items = remaining
	q.mu.Unlock()
}

// GetItems returns a snapshot of all queue items. Each entry is a copy: the
// transfer goroutine advances the byte counters under the queue lock, so
// handing out the live pointers would let a reader catch them mid-write.
func (q *TransferQueue) GetItems() []*TransferItem {
	q.mu.Lock()
	defer q.mu.Unlock()

	result := make([]*TransferItem, 0, len(q.items))
	for _, item := range q.items {
		snapshot := *item
		result = append(result, &snapshot)
	}
	return result
}

// setTotal and addProgress publish the byte counters under the queue lock so
// the progress the UI polls can never be read as a torn value.
func (q *TransferQueue) setTotal(item *TransferItem, total int64) {
	q.mu.Lock()
	item.TotalBytes = total
	q.mu.Unlock()
}

// sourceReplaced reports whether the source is no longer the file the first attempt
// saw, judged by size and time as rsync does. Continuing would join the halves of two
// files, and the length check at the end could not tell.
func (q *TransferQueue) sourceReplaced(item *TransferItem, size int64, mod time.Time) bool {
	q.mu.Lock()
	defer q.mu.Unlock()
	seen := item.srcSize != 0 || !item.srcMod.IsZero()
	unchanged := item.srcSize == size && item.srcMod.Equal(mod)
	item.srcSize, item.srcMod = size, mod
	return seen && !unchanged
}

// startClock begins measuring the speed of an attempt that continues at from.
func (q *TransferQueue) startClock(item *TransferItem, from int64) {
	q.mu.Lock()
	item.rateAt, item.rateFrom = time.Now(), from
	q.mu.Unlock()
}

func (q *TransferQueue) addProgress(item *TransferItem, n int64) {
	q.mu.Lock()
	item.TransferBytes += n
	q.mu.Unlock()
}

func (q *TransferQueue) processNext() {
	for {
		q.mu.Lock()
		if q.client == nil || q.active >= q.maxConc {
			// Hand the worker slot back while still holding the lock, so an item
			// added after this point can always start a fresh worker.
			q.workers--
			q.mu.Unlock()
			return
		}

		// Find next pending item. A paused row is skipped, and so is one whose
		// pump has not exited yet - its file handles belong to that goroutine.
		var nextItem *TransferItem
		for _, item := range q.items {
			if item.Status == StatusPending && !item.running {
				nextItem = item
				break
			}
		}

		if nextItem == nil {
			q.workers--
			q.mu.Unlock()
			return
		}

		nextItem.Status = StatusInProgress
		nextItem.running = true
		nextItem.StartTime = time.Now().Format(time.RFC3339)
		q.active++
		client := q.client
		q.mu.Unlock()
		// The row just changed state; let a listener render it even if the
		// cadence window has not expired since the last ring.
		q.notifyProgress()

		// Execute transfer, retrying transient link failures from wherever
		// the bytes actually stopped.
		var err error
		if nextItem.Direction == Download {
			err = q.retryTransfer(nextItem, client, q.doDownload)
		} else {
			err = q.retryTransfer(nextItem, client, q.doUpload)
		}

		if err != nil && !errors.Is(err, errPaused) && !q.isPaused(nextItem) {
			nextItem.discardPart()
		}
		q.finish(nextItem, err)
		// A loop, because calling processNext again would grow the stack.
	}
}

// finish records the outcome of a transfer and frees its slot. A cancelled row stays
// cancelled, although the copy returned an error. A paused row gets no end time.
func (q *TransferQueue) finish(item *TransferItem, err error) {
	q.mu.Lock()
	q.active--
	item.running = false
	paused := item.Status == StatusPaused || errors.Is(err, errPaused)
	switch {
	case paused:
		item.Status = StatusPaused
	case item.Status == StatusCancelled:
	case err != nil:
		item.Status = StatusFailed
		item.Error = err
		item.ErrorMsg = err.Error()
	default:
		item.Status = StatusCompleted
	}
	if !paused {
		item.EndTime = time.Now().Format(time.RFC3339)
	}
	// Another row may be waiting. This does nothing while this worker still runs, but
	// helps if all others have ended.
	q.startWorker()
	q.mu.Unlock()
	// The final state must reach the UI whatever the cadence window says.
	q.notifyProgressForced()
}

func (q *TransferQueue) doDownload(client *sftp.Client, item *TransferItem) (err error) {
	// Bytes already on disk: 0 for a fresh row, and where a pause stopped for a
	// resumed one. Both sides are opened around this offset.
	done := q.bytesDone(item)

	// Get remote file info for size
	info, err := client.Stat(item.RemotePath)
	if err != nil {
		return fmt.Errorf("stat remote: %w", err)
	}
	// The remote file is the source here. If it is not the one this row started
	// copying, nothing already on disk belongs to it and the copy must start over.
	if q.sourceReplaced(item, info.Size(), info.ModTime()) {
		done = 0
		q.setDone(item, 0)
	}
	q.setTotal(item, info.Size())

	// The counter is only as good as the file it describes. If the partial was
	// deleted or shortened behind our back, continuing from its real length beats
	// stitching unrelated bytes onto the end of it.
	if item.partLocal == "" {
		target := resolveLocal(item.LocalPath)
		item.partLocal = filepath.Join(filepath.Dir(target), remotefile.PartName(filepath.Base(target)))
	}
	if fi, serr := os.Stat(item.partLocal); serr != nil {
		done = 0
	} else if fi.Size() < done {
		done = fi.Size()
	}
	if q.bytesDone(item) != done {
		q.setDone(item, done)
	}

	// Open remote file
	src, err := client.Open(item.RemotePath)
	if err != nil {
		return fmt.Errorf("open remote: %w", err)
	}
	defer src.Close()
	if done > 0 {
		if _, err := src.Seek(done, io.SeekStart); err != nil {
			return fmt.Errorf("seek remote: %w", err)
		}
	}

	// Not O_APPEND: the offset is set on the handle, as on the remote side.
	flags := os.O_WRONLY | os.O_CREATE
	if done == 0 {
		flags |= os.O_TRUNC
	}
	dst, err := os.OpenFile(item.partLocal, flags, 0o666)
	if err != nil {
		return fmt.Errorf("create local: %w", err)
	}
	defer dst.Close()
	if done > 0 {
		if _, err := dst.Seek(done, io.SeekStart); err != nil {
			return fmt.Errorf("seek local: %w", err)
		}
		// Anything the partial holds beyond the counter is somebody else's bytes;
		// dropping it keeps a resumed file exactly the length of the remote one.
		if err := dst.Truncate(done); err != nil {
			return fmt.Errorf("truncate local: %w", err)
		}
	}

	// Transfer with progress tracking
	q.startClock(item, done)
	buf := make([]byte, copyChunkSize)
	for {
		select {
		case <-item.cancel:
			return fmt.Errorf("cancelled")
		default:
		}
		if q.isPaused(item) {
			return errPaused
		}
		// Cadence-gated: with no listener registered this is one mutex pair,
		// and inside a copyChunkSize byte write that costs far less than the I/O.
		q.notifyProgress()

		n, readErr := src.Read(buf)
		if n > 0 {
			_, writeErr := dst.Write(buf[:n])
			if writeErr != nil {
				return fmt.Errorf("write: %w", writeErr)
			}
			q.addProgress(item, int64(n))
		}
		if readErr == io.EOF {
			break
		}
		if readErr != nil {
			return fmt.Errorf("read: %w", readErr)
		}
	}

	// The length proves that the copy arrived whole, e.g. despite a full disk. Closed
	// first, because that writes the last bytes.
	if cerr := dst.Close(); cerr != nil {
		return fmt.Errorf("close local: %w", cerr)
	}
	fi, serr := os.Stat(item.partLocal)
	if serr != nil {
		return fmt.Errorf("verify local: %w", serr)
	}
	if err := verifySize("local file", fi.Size(), info.Size()); err != nil {
		return err
	}
	if itemCancelled(item) {
		return fmt.Errorf("cancelled")
	}
	// The copy is good without it, so a failure does not matter.
	if mod := info.ModTime(); usableDate(mod) {
		_ = os.Chtimes(item.partLocal, time.Now(), mod)
	}
	if err := os.Rename(item.partLocal, resolveLocal(item.LocalPath)); err != nil {
		return fmt.Errorf("replace local: %w", err)
	}
	item.partLocal = ""
	return nil
}

func (q *TransferQueue) doUpload(client *sftp.Client, item *TransferItem) (err error) {
	// Bytes already delivered to the remote side: 0 for a fresh row, and where a
	// pause stopped for a resumed one.
	done := q.bytesDone(item)

	// Get local file info
	info, err := os.Stat(item.LocalPath)
	if err != nil {
		return fmt.Errorf("stat local: %w", err)
	}
	// Same rule as the download side, with the roles swapped: the local file is the
	// source, so a replacement since the pause means the bytes already delivered
	// remotely came from a different file.
	if q.sourceReplaced(item, info.Size(), info.ModTime()) {
		done = 0
		q.setDone(item, 0)
	}
	q.setTotal(item, info.Size())

	if item.replace == nil {
		r, rerr := remotefile.Begin(client, item.RemotePath)
		if rerr != nil {
			return fmt.Errorf("create remote: %w", rerr)
		}
		item.replace = r
		done = 0
		q.setDone(item, 0)
	}
	item.replace.Rebind(client)
	part := item.replace.Part

	// The remote length is the only trustworthy offset: if that file was removed
	// or truncated meanwhile, appending at the remembered position would produce
	// content that is neither the old nor the new file.
	if done > 0 {
		if fi, serr := client.Stat(part); serr != nil {
			done = 0
		} else if fi.Size() < done {
			done = fi.Size()
		}
		if q.bytesDone(item) != done {
			q.setDone(item, done)
		}
	}

	// Open local file
	src, err := os.Open(item.LocalPath)
	if err != nil {
		return fmt.Errorf("open local: %w", err)
	}
	defer src.Close()
	if done > 0 {
		if _, err := src.Seek(done, io.SeekStart); err != nil {
			return fmt.Errorf("seek local: %w", err)
		}
	}

	// Create remote file - or continue the one a pause left behind, at the offset
	// the protocol writes will carry.
	flags := os.O_WRONLY | os.O_CREATE
	if done == 0 {
		flags |= os.O_TRUNC
	}
	dst, err := client.OpenFile(part, flags)
	if err != nil {
		return fmt.Errorf("create remote: %w", err)
	}
	defer dst.Close()
	if done > 0 {
		if _, err := dst.Seek(done, io.SeekStart); err != nil {
			return fmt.Errorf("seek remote: %w", err)
		}
		// Same rule as the download side: the counter decides where the resumed
		// copy ends, so a remote file left longer by an earlier attempt is cut back.
		if err := dst.Truncate(done); err != nil {
			return fmt.Errorf("truncate remote: %w", err)
		}
	}

	// Transfer with progress tracking
	q.startClock(item, done)
	buf := make([]byte, copyChunkSize)
	for {
		select {
		case <-item.cancel:
			return fmt.Errorf("cancelled")
		default:
		}
		if q.isPaused(item) {
			return errPaused
		}
		q.notifyProgress()

		n, readErr := src.Read(buf)
		if n > 0 {
			_, writeErr := dst.Write(buf[:n])
			if writeErr != nil {
				return fmt.Errorf("write: %w", writeErr)
			}
			q.addProgress(item, int64(n))
		}
		if readErr == io.EOF {
			break
		}
		if readErr != nil {
			return fmt.Errorf("read: %w", readErr)
		}
	}

	// The length proves that the server kept what it accepted, e.g. despite a full
	// disk.
	if cerr := dst.Close(); cerr != nil {
		return fmt.Errorf("close remote: %w", cerr)
	}
	fi, serr := client.Stat(part)
	if serr != nil {
		return fmt.Errorf("verify remote: %w", serr)
	}
	if err := verifySize("remote", fi.Size(), info.Size()); err != nil {
		return err
	}
	if itemCancelled(item) {
		return fmt.Errorf("cancelled")
	}
	// Some servers refuse this, and the copy is good without it.
	if mod := info.ModTime(); usableDate(mod) {
		_ = client.Chtimes(part, time.Now(), mod)
	}
	if err := item.replace.Commit(); err != nil {
		return err
	}
	item.replace = nil
	return nil
}

// usableDate reports whether a file date is worth copying. SFTP counts seconds since
// 1970 in 32 bits, and zero is what a server that names no date looks like.
func usableDate(t time.Time) bool { return t.Unix() > 0 && t.Unix() <= math.MaxUint32 }

// resolveLocal follows a symbolic link at the destination, so the file it points
// at is replaced and the link survives.
func resolveLocal(p string) string {
	if fi, err := os.Lstat(p); err == nil && fi.Mode()&os.ModeSymlink != 0 {
		if target, terr := filepath.EvalSymlinks(p); terr == nil {
			return target
		}
	}
	return p
}
