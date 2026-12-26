package sftpclient

import (
	"bufio"
	"io"
	"strconv"
	"strings"
	"sync"
)

// maxIDFile caps how much of the account files we read, so an unexpected
// response cannot make us buffer without bound.
const maxIDFile = 1 << 20 // 1 MiB

// passwdPath and groupPath are read over the same SFTP session to turn numeric
// ids into names.
const (
	passwdPath = "/etc/passwd"
	groupPath  = "/etc/group"
)

// parseIDLine reads the id and name from a line of /etc/passwd or /etc/group; both
// start with name:password:id. It reports false for anything else, such as NIS entries
// ("+user").
func parseIDLine(line string) (id string, name string, ok bool) {
	fields := strings.Split(strings.TrimSpace(line), ":")
	if len(fields) < 3 {
		return "", "", false
	}
	name = fields[0]
	if name == "" || strings.HasPrefix(name, "+") || strings.HasPrefix(name, "-") {
		return "", "", false
	}
	if _, err := strconv.ParseUint(fields[2], 10, 32); err != nil {
		return "", "", false
	}
	return fields[2], name, true
}

// idMaps resolves numeric ids to account names. SFTP gives numbers only, so the account
// files are read over the same session. Accounts from LDAP or NIS are not in them and
// keep their number.
type idMaps struct {
	once   sync.Once
	c      *Client
	users  map[string]string
	groups map[string]string
	// uids and gids lead the other way. They are read separately because a second
	// name for an id (toor for 0) is missing from the maps above.
	uids map[string]int
	gids map[string]int
}

// readIDNames loads one account file into an id -> name map and its reverse. The
// first line wins where an id or a name occurs twice, as it does on the server. A
// missing or unreadable file yields empty maps, which leaves every id numeric.
func (m *idMaps) readIDNames(path string) (map[string]string, map[string]int) {
	out, ids := map[string]string{}, map[string]int{}
	f, err := m.c.sftp.Open(path)
	if err != nil {
		return out, ids
	}
	defer f.Close()

	sc := bufio.NewScanner(io.LimitReader(f, maxIDFile))
	for sc.Scan() {
		id, name, ok := parseIDLine(sc.Text())
		if !ok {
			continue
		}
		if _, dup := out[id]; !dup {
			out[id] = name
		}
		if _, dup := ids[name]; !dup {
			ids[name], _ = strconv.Atoi(id)
		}
	}
	// A torn read would show some names and some numbers for the whole session. The
	// numbers alone are always right.
	if err := sc.Err(); err != nil {
		return map[string]string{}, map[string]int{}
	}
	return out, ids
}

func (m *idMaps) load() {
	m.users, m.uids = m.readIDNames(passwdPath)
	m.groups, m.gids = m.readIDNames(groupPath)
}

// lookupName resolves id through table, falling back to the decimal text of id.
func lookupName(table map[string]string, id uint32) string {
	key := strconv.FormatUint(uint64(id), 10)
	if n, ok := table[key]; ok {
		return n
	}
	return key
}

func (m *idMaps) user(uid uint32) string {
	m.once.Do(m.load)
	return lookupName(m.users, uid)
}

func (m *idMaps) group(gid uint32) string {
	m.once.Do(m.load)
	return lookupName(m.groups, gid)
}

func (m *idMaps) userID(name string) (int, bool) {
	m.once.Do(m.load)
	id, ok := m.uids[name]
	return id, ok
}

func (m *idMaps) groupID(name string) (int, bool) {
	m.once.Do(m.load)
	id, ok := m.gids[name]
	return id, ok
}
