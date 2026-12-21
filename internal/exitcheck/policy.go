// Package exitcheck restores vault handles only when the whole operation is safe.
package exitcheck

import (
	"path/filepath"
	"slices"
	"strings"

	"github.com/sleepycroc/igy/internal/token"
)

// Policy grants exact, clean absolute file names, never directories or globs.
// Matching is lexical. The caller must bind the path to the actual write target
// (including any symlink resolution); this package does no filesystem I/O.
type Policy struct {
	AllowedPaths []string
}

// Destination is a command, a file classified by File, or an external send.
// Pass values, not pointers.
type Destination interface{ destination() }

// Command represents actual execution, not a command transcript.
type Command struct{}

// ExternalSend names a sending tool. Use it for unrecognized tools too.
type ExternalSend string

type (
	secretFile string
	sourceFile string
)

func (Command) destination()      {}
func (ExternalSend) destination() {}
func (secretFile) destination()   {}
func (sourceFile) destination()   {}

// File classifies only .env and .env.* basenames as secret files.
func File(path string) Destination {
	name := filepath.Base(path)
	if name == ".env" || strings.HasPrefix(name, ".env.") {
		return secretFile(path)
	}
	return sourceFile(path)
}

func (p Policy) denial(dst Destination, kind token.Type) string {
	var guidance string
	switch d := dst.(type) {
	case Command, secretFile:
	case sourceFile:
		path := string(d)
		if !filepath.IsAbs(path) || filepath.Clean(path) != path || !slices.Contains(p.AllowedPaths, path) {
			guidance = "Read the credential from an environment variable instead of writing it into source."
		}
	case ExternalSend:
		guidance = "Remove keys and passwords before sending to an external service."
	case *Command, *secretFile, *sourceFile, *ExternalSend:
		return "Pass a destination value rather than a pointer."
	default:
		return "Specify a recognized destination."
	}
	switch kind {
	case token.KEY, token.PW:
		return guidance
	case token.EMAIL, token.PHONE, token.RRN, token.CARD, token.NAME:
		return ""
	default:
		return "Use a supported token type."
	}
}
