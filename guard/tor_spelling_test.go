package guard

import (
	"context"
	"encoding/json"
	"testing"
)

// #233: 全角のドットなどで書いた .onion も、net/http は IDNA で写して .onion へつなぐ。
// WebFetch と MCP の url の床は、その綴りでも止める。
func TestTorFloorBlocksIDNAOnionSpellings(t *testing.T) {
	g := New()
	for _, c := range []struct{ tool, url string }{
		{"WebFetch", "https://abcdefghijklmnop．onion/"},
		{"WebFetch", "https://abcdefghijklmnop%EF%BC%8Eonion/"},
		{"mcp__browser__browser_navigate", "https://abcdefghijklmnop。onion/login"},
		{"mcp__playwright__navigate", "abcdefghijklmnop.ｏｎｉｏｎ/login"},
	} {
		raw, _ := json.Marshal(map[string]string{"url": c.url})
		blocked, msg, _ := g.Hooks().PreToolUse(context.Background(), c.tool, raw)
		if !blocked {
			t.Errorf("%s %q: want block, got allow", c.tool, c.url)
			continue
		}
		if want := systemBlockMessage(torBlockReason); msg != want {
			t.Errorf("%s %q: block message = %q, want %q", c.tool, c.url, msg, want)
		}
	}
}
