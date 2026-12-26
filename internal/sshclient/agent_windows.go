package sshclient

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

// agentSources are the agents asked, in this order. A var for the tests.
var agentSources = []agentSource{openSSHAgent, pageant}

const agentPipe = `\\.\pipe\openssh-ssh-agent`

// openSSHAgent talks to the ssh-agent service of Windows, or to whatever pipe
// SSH_AUTH_SOCK names. Other values, such as the sockets of Git Bash, are not for us.
func openSSHAgent() (func([]byte) ([]byte, error), func(), error) {
	name := agentPipe
	if v := os.Getenv("SSH_AUTH_SOCK"); strings.HasPrefix(v, `\\.\pipe\`) {
		name = v
	}
	path, err := windows.UTF16PtrFromString(name)
	if err != nil {
		return nil, nil, err
	}
	var h windows.Handle
	for try := 0; ; try++ {
		// The service has to learn who we are to find our keys, and no more than that.
		h, err = windows.CreateFile(path, windows.GENERIC_READ|windows.GENERIC_WRITE, 0, nil, windows.OPEN_EXISTING,
			windows.SECURITY_SQOS_PRESENT|windows.SECURITY_IDENTIFICATION, 0)
		if !errors.Is(err, windows.ERROR_PIPE_BUSY) || try == 20 {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if errors.Is(err, windows.ERROR_FILE_NOT_FOUND) {
		return nil, nil, errAgentAbsent
	}
	if err != nil {
		return nil, nil, fmt.Errorf("open %s: %w", name, err)
	}
	pipe := os.NewFile(uintptr(h), name)
	return func(msg []byte) ([]byte, error) {
		if _, err := pipe.Write(agentMessage(msg)); err != nil {
			return nil, err
		}
		return readAgentMessage(pipe)
	}, func() { _ = pipe.Close() }, nil
}

var (
	user32      = windows.NewLazySystemDLL("user32.dll")
	findWindow  = user32.NewProc("FindWindowW")
	sendMessage = user32.NewProc("SendMessageW")
)

const (
	wmCopyData = 0x004A
	// pageantCopyID marks the request, AGENT_COPYDATA_ID in PuTTY.
	pageantCopyID = 0x804e50ba
)

type copyData struct {
	id   uintptr
	size uint32
	data unsafe.Pointer
}

// pageantClass is both the class and the title of Pageant's window. A var for the tests.
var pageantClass = "Pageant"

func pageantWindow() uintptr {
	name, err := windows.UTF16PtrFromString(pageantClass)
	if err != nil {
		return 0
	}
	hwnd, _, _ := findWindow.Call(uintptr(unsafe.Pointer(name)), uintptr(unsafe.Pointer(name)))
	return hwnd
}

// pageant talks to PuTTY's agent.
func pageant() (func([]byte) ([]byte, error), func(), error) {
	if pageantWindow() == 0 {
		return nil, nil, errAgentAbsent
	}
	return askPageant, func() {}, nil
}

// askPageant puts the message into shared memory and sends its name to Pageant's window,
// which leaves the answer in the same place.
func askPageant(msg []byte) ([]byte, error) {
	hwnd := pageantWindow()
	if hwnd == 0 {
		return nil, errors.New("the Pageant window was closed")
	}
	msg = agentMessage(msg)
	if len(msg) > maxAgentMessage {
		return nil, fmt.Errorf("agent message of %d bytes", len(msg))
	}
	sa, err := ownerOnly()
	if err != nil {
		return nil, err
	}
	name := fmt.Sprintf("PageantRequest%08x", windows.GetCurrentThreadId())
	wide, err := windows.UTF16PtrFromString(name)
	if err != nil {
		return nil, err
	}
	mapping, err := windows.CreateFileMapping(windows.InvalidHandle, sa, windows.PAGE_READWRITE, 0, maxAgentMessage, wide)
	if err != nil {
		return nil, fmt.Errorf("shared memory for Pageant: %w", err)
	}
	defer func() { _ = windows.CloseHandle(mapping) }()
	addr, err := windows.MapViewOfFile(mapping, windows.FILE_MAP_WRITE, 0, 0, 0)
	if err != nil {
		return nil, fmt.Errorf("shared memory for Pageant: %w", err)
	}
	defer func() { _ = windows.UnmapViewOfFile(addr) }()
	// The address comes from Windows, not from Go's memory, which vet cannot know.
	shared := unsafe.Slice(*(**byte)(unsafe.Pointer(&addr)), maxAgentMessage)
	copy(shared, msg)

	ansi := append([]byte(name), 0)
	request := copyData{id: pageantCopyID, size: uint32(len(ansi)), data: unsafe.Pointer(&ansi[0])}
	if ok, _, _ := sendMessage.Call(hwnd, wmCopyData, 0, uintptr(unsafe.Pointer(&request))); ok == 0 {
		return nil, errors.New("no answer from Pageant")
	}
	return readAgentMessage(bytes.NewReader(shared))
}

// ownerOnly makes the current user the owner of the shared memory, which is how Pageant
// recognises its own user. In a program run as administrator it would be the group.
func ownerOnly() (*windows.SecurityAttributes, error) {
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return nil, err
	}
	sid := user.User.Sid.String()
	sd, err := windows.SecurityDescriptorFromString("O:" + sid + "D:(A;;GA;;;" + sid + ")")
	if err != nil {
		return nil, err
	}
	return &windows.SecurityAttributes{Length: uint32(unsafe.Sizeof(windows.SecurityAttributes{})), SecurityDescriptor: sd}, nil
}
