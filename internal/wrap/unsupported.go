//go:build (!darwin && !linux) || !cgo

package wrap

import (
	"context"
	"errors"
)

// Supported reports whether this build has a native PTY.
const Supported = false

// Run reports the platform limitation without opening the vault or a harness.
func (*Runner) Run(context.Context, string, []string) (int, error) {
	return 0, errors.New("igy run: unsupported platform or build (requires macOS or Linux with native PTY support)")
}
