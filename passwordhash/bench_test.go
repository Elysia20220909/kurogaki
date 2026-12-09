package passwordhash

import "testing"

// Run with: go test ./passwordhash/ -run '^$' -bench . -benchtime 20x
func BenchmarkHashCurrentParameters(b *testing.B) {
	input := randomInput()
	b.ReportAllocs()
	for b.Loop() {
		if _, err := Hash(b.Context(), input); err != nil {
			b.Fatal(err)
		}
	}
}
