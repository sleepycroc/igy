package detect_test

import (
	"strings"
	"testing"

	"github.com/sleepycroc/igy/internal/detect"
)

func BenchmarkDetect1MB(b *testing.B) {
	const size = 1_000_000
	block := strings.Repeat("build: compiling example module; no changes\n", 20) +
		"OPENAI_API_KEY_TEST=sk-proj-" + strings.Repeat("A", 124) +
		"\ncontact fake@example.invalid; 010-0000-0000; 4111 1111 1111 1111; fake-passphrase\n"
	text := strings.Repeat(block, size/len(block)+1)[:size]
	opts := detect.Options{Registered: []detect.Registered{{Type: detect.Password, Normalized: "fake-passphrase"}}}
	b.SetBytes(size)
	b.ReportAllocs()
	for b.Loop() {
		detect.Detect(text, opts)
	}
}
