//go:build !darwin && !linux

package wrap

import (
	"context"
	"errors"
)

// Supported reports whether the wrapper supports this operating system.
const Supported = false

// Run reports the platform limitation without opening the vault or a harness.
func (*Runner) Run(context.Context, string, []string) (int, error) {
	return 0, errors.New("igy run: unsupported platform (requires macOS or Linux)")
}
