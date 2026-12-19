package winsensor

import (
	"fmt"
	"strings"
	"testing"
)

func manifestJSON(entries ...string) []byte {
	return []byte(`{"canaries":[` + strings.Join(entries, ",") + `]}`)
}

func entry(name, path string, selfCheck bool) string {
	return fmt.Sprintf(`{"name":%q,"path":%q,"self_check":%v}`, name, path, selfCheck)
}

func TestParseManifestAcceptsValidList(t *testing.T) {
	m, err := ParseManifest(manifestJSON(
		entry("docs-passwords", docsCanary, false),
		entry("self-check", selfCheckPath, true),
	))
	if err != nil {
		t.Fatalf("ParseManifest: %v", err)
	}
	if len(m.Canaries) != 2 || !m.Canaries[1].SelfCheck {
		t.Fatalf("manifest = %+v", m)
	}
}

// Windows editors and Windows PowerShell 5.1 save UTF-8 with a byte-order mark.
func TestParseManifestAcceptsByteOrderMark(t *testing.T) {
	raw := append([]byte{0xEF, 0xBB, 0xBF}, manifestJSON(entry("self-check", selfCheckPath, true))...)
	m, err := ParseManifest(raw)
	if err != nil || len(m.Canaries) != 1 {
		t.Fatalf("a canary list saved as UTF-8 with BOM was refused: %v", err)
	}
	if _, err := ParseManifest(append([]byte{0xEF, 0xBB, 0xBF, 0xEF, 0xBB, 0xBF}, manifestJSON(entry("self-check", selfCheckPath, true))...)); err == nil {
		t.Fatal("only one leading byte-order mark is skipped")
	}
}

func TestParseManifestRejectsInvalidLists(t *testing.T) {
	self := entry("self-check", selfCheckPath, true)
	var tooMany []string
	for i := 0; i <= MaxCanaries; i++ {
		tooMany = append(tooMany, entry(fmt.Sprintf("c%d", i), fmt.Sprintf(`C:\decoys\%d.txt`, i), i == 0))
	}
	cases := map[string][]byte{
		"not json":                  []byte(`canaries: []`),
		"empty":                     manifestJSON(),
		"unknown field":             []byte(`{"canaries":[` + self + `],"upload_url":"https://example.invalid/"}`),
		"trailing data":             append(manifestJSON(self), []byte(` {"canaries":[]}`)...),
		"no self-check":             manifestJSON(entry("a", docsCanary, false)),
		"two self-checks":           manifestJSON(self, entry("b", docsCanary, true)),
		"duplicate name":            manifestJSON(self, entry("a", docsCanary, false), entry("a", sshCanary, false)),
		"duplicate path, case only": manifestJSON(self, entry("a", docsCanary, false), entry("b", strings.ToUpper(docsCanary), false)),
		"same path on two volumes":  manifestJSON(self, entry("a", `C:\decoys\x.txt`, false), entry("b", `D:\decoys\x.txt`, false)),
		"bad name":                  manifestJSON(self, entry("Docs Passwords", docsCanary, false)),
		"relative path":             manifestJSON(self, entry("a", `Documents\passwords.txt`, false)),
		"forward slashes":           manifestJSON(self, entry("a", `C:/Users/alice/passwords.txt`, false)),
		"parent segment":            manifestJSON(self, entry("a", `C:\Users\alice\..\bob\passwords.txt`, false)),
		"directory":                 manifestJSON(self, entry("a", `C:\Users\alice\Documents\`, false)),
		"unc path":                  manifestJSON(self, entry("a", `\\server\share\passwords.txt`, false)),
		"device path":               manifestJSON(self, entry("a", `\Device\HarddiskVolume3\passwords.txt`, false)),
		"control character":         manifestJSON(self, entry("a", "C:\\decoys\\x\n.txt", false)),
		"too many":                  manifestJSON(tooMany...),
		"oversize":                  []byte(`{"canaries":[` + self + `]}` + strings.Repeat(" ", maxManifestBytes)),
	}
	for name, raw := range cases {
		t.Run(name, func(t *testing.T) {
			if m, err := ParseManifest(raw); err == nil {
				t.Fatalf("accepted: %+v", m)
			}
		})
	}
}
