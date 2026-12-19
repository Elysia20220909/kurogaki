package winsensor

import (
	"bytes"
	"encoding/json"
	"io"
	"regexp"
	"strings"
	"unicode/utf8"
)

const (
	MaxCanaries      = 64
	maxManifestBytes = 1 << 20
	maxCanaryPath    = 1024
)

// Canary is one decoy file the operator has put an audit SACL on.
type Canary struct {
	// Name is the label written to the output in place of anything identifying.
	Name string `json:"name"`
	// Path is the file's drive-letter path, for example C:\Users\me\Documents\passwords.txt.
	Path string `json:"path"`
	// SelfCheck marks the one canary the export procedure reads on purpose each time.
	SelfCheck bool `json:"self_check,omitempty"`
}

// Manifest is the local list of canaries. Events on any other path are dropped,
// so an audit entry the operator forgot about cannot widen what is exported.
type Manifest struct {
	Canaries []Canary `json:"canaries"`
}

var canaryName = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,63}$`)

// ParseManifest reads and validates the canary list. Unknown fields are refused:
// a manifest is security configuration, and a misspelt key should not be ignored.
// One leading UTF-8 byte-order mark is skipped, because Windows editors add it.
func ParseManifest(raw []byte) (Manifest, error) {
	if len(raw) > maxManifestBytes {
		return Manifest{}, invalid("canary list is larger than %d bytes", maxManifestBytes)
	}
	raw = bytes.TrimPrefix(raw, utf8BOM)
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	var m Manifest
	if err := d.Decode(&m); err != nil {
		return Manifest{}, invalid("canary list: %v", err)
	}
	if _, err := d.Token(); err != io.EOF {
		return Manifest{}, invalid("canary list: unexpected data after the JSON object")
	}
	if _, err := m.index(); err != nil {
		return Manifest{}, err
	}
	return m, nil
}

// index validates the manifest and keys each canary by its volume-relative,
// lower-cased path, the form in which an event's object name is looked up.
func (m Manifest) index() (map[string]Canary, error) {
	if len(m.Canaries) < 1 || len(m.Canaries) > MaxCanaries {
		return nil, invalid("canary list must hold 1 to %d canaries", MaxCanaries)
	}
	byPath := make(map[string]Canary, len(m.Canaries))
	names := map[string]bool{}
	selfChecks := 0
	for _, c := range m.Canaries {
		if !canaryName.MatchString(c.Name) {
			return nil, invalid("canary name %q must be 1-64 characters of a-z, 0-9, _ or -", c.Name)
		}
		if names[c.Name] {
			return nil, invalid("canary name %q is used twice", c.Name)
		}
		names[c.Name] = true
		key, problem := canaryKey(c.Path)
		if problem != "" {
			return nil, invalid("canary %q: %s", c.Name, problem)
		}
		if other, dup := byPath[key]; dup {
			// The volume is not compared (an event may name it as a device), so the
			// same path on two drives cannot be told apart either.
			return nil, invalid("canaries %q and %q have the same path apart from drive or case", other.Name, c.Name)
		}
		byPath[key] = c
		if c.SelfCheck {
			selfChecks++
		}
	}
	if selfChecks != 1 {
		return nil, invalid("exactly one canary must be marked self_check, found %d", selfChecks)
	}
	return byPath, nil
}

// canaryKey returns the lookup key for a manifest path, or what is wrong with it.
func canaryKey(path string) (key, problem string) {
	if len(path) > maxCanaryPath || !utf8.ValidString(path) {
		return "", "path is too long or not UTF-8"
	}
	for _, r := range path {
		if r < 0x20 || r == 0x7f {
			return "", "path contains a control character"
		}
	}
	if len(path) < 4 || !isLetter(path[0]) || path[1] != ':' || path[2] != '\\' {
		return "", `path must be a drive-letter path such as C:\Users\me\file.txt`
	}
	if strings.ContainsRune(path, '/') {
		return "", "path must use backslashes"
	}
	for _, segment := range strings.Split(path[3:], `\`) {
		if segment == "" || segment == "." || segment == ".." {
			return "", "path must name a file, without empty, . or .. segments"
		}
	}
	key, _ = volumeRelative(path)
	return key, ""
}

func isLetter(b byte) bool { return b >= 'a' && b <= 'z' || b >= 'A' && b <= 'Z' }

const devicePrefix = `\device\harddiskvolume`

// volumePrefixLen returns how many leading bytes of p name the volume: "C:",
// "\Device\HarddiskVolume3", each optionally behind "\\?\" or "\??\". It returns
// -1 for any other form (UNC, relative), which this package does not match or rewrite.
func volumePrefixLen(p string) int {
	skip := 0
	if strings.HasPrefix(p, `\\?\`) || strings.HasPrefix(p, `\??\`) {
		skip = 4
		p = p[4:]
	}
	if len(p) >= 3 && isLetter(p[0]) && p[1] == ':' && p[2] == '\\' {
		return skip + 2
	}
	if len(p) > len(devicePrefix) && strings.EqualFold(p[:len(devicePrefix)], devicePrefix) {
		i := len(devicePrefix)
		for i < len(p) && p[i] >= '0' && p[i] <= '9' {
			i++
		}
		if i > len(devicePrefix) && i < len(p) && p[i] == '\\' {
			return skip + i
		}
	}
	return -1
}

// volumeRelative is the lookup key for a path: the part after the volume, lower-cased.
// Event 4663 can name the same file by drive letter or by device, so the volume
// itself is left out of the comparison.
func volumeRelative(p string) (string, bool) {
	n := volumePrefixLen(p)
	if n < 0 {
		return "", false
	}
	return strings.ToLower(p[n:]), true
}

var sharedProfiles = map[string]bool{"public": true, "default": true, "default user": true, "all users": true}

// maskProfile replaces "<volume>\Users\<name>" with %USERPROFILE%, so the account
// name in a profile path does not reach the output. Shared profiles are not a
// person's name and are left as they are. A name that appears anywhere else in a
// path is not recognised.
func maskProfile(p string) string {
	n := volumePrefixLen(p)
	if n < 0 {
		return p
	}
	const users = `\users\`
	rest := p[n:]
	if len(rest) <= len(users) || !strings.EqualFold(rest[:len(users)], users) {
		return p
	}
	name, tail := rest[len(users):], ""
	if i := strings.IndexByte(name, '\\'); i >= 0 {
		name, tail = name[:i], name[i:]
	}
	if name == "" || sharedProfiles[strings.ToLower(name)] {
		return p
	}
	return `%USERPROFILE%` + tail
}
