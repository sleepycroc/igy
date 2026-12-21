// Package adapter connects harness-specific wire formats to the igy engine.
//
// First-time notices are at most once per nonempty harness session. The
// engine claims masked and token-info notices in the vault when computed;
// the adapter claims the token-independent protocol line on the first prompt.
// Encoding or writing the response can fail after a claim, so the notice may
// be lost. We do not save prompts or queue notices for replay. Masking and
// destination checks still run on every event, including retries.
//
// Blocked and restored notices are per call. A restored notice can cross
// processes in a one-shot receipt for the matching session and tool result.
package adapter

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"

	"github.com/sleepycroc/igy/internal/engine"
	"github.com/sleepycroc/igy/internal/exitcheck"
)

// Boundary selects the only component permitted to restore tool inputs.
type Boundary string

// Restore owners and their corresponding proxy modes.
const (
	Hook  Boundary = "hook"
	Proxy Boundary = "proxy"
)

// Profile describes capabilities, not whether setup has been applied.
type Profile struct {
	Events                  map[string]Event
	Name, Tier, Limitations string
	Restore                 Boundary
}

// TierReport caps proxy-only and fail-open integrations at basic.
func (p Profile) TierReport() string {
	if p.Restore == Proxy || !p.canBlockTools() {
		return "basic"
	}
	return p.Tier
}

func (p Profile) canBlockTools() bool {
	found := false
	for _, event := range p.Events {
		if event.Flow == PreTool {
			if event.Block == nil || event.Parse == nil {
				return false
			}
			found = true
		}
	}
	return found
}

// Harness owns discovery, event codecs and deterministic config rendering.
// Configure receives an original file (nil if absent), never a previous patch.
type Harness interface {
	Profile() Profile
	Installed() bool
	ConfigPaths() ([]string, error)
	Configure(File, Route) ([]byte, error)
}

// Launcher is a harness whose setup installs a shim that starts it through
// `igy run`. Shim returns "" where the wrapper is unsupported.
type Launcher interface {
	Shim() (string, error)
}

// Diagnoser is a harness that can detect settings which switch its hooks
// off. Each problem is a short line for setup and status.
type Diagnoser interface {
	Problems() ([]string, error)
}

// File is one of the harness's configuration files.
type File struct {
	Path string
	Data []byte
}

// Route is the local proxy endpoint and the command required to serve it.
type Route struct {
	BaseURL, Command string
}

// Registry preserves display order. The CLI composes it from adapter packages.
type Registry []Harness

// Lookup selects a registered harness by CLI name.
func (r Registry) Lookup(name string) (Harness, error) {
	for _, h := range r {
		if h.Profile().Name == name {
			return h, nil
		}
	}
	return nil, errors.New("unknown harness")
}

// Flow maps a native event name to a shared operation.
type Flow string

// ObservePrompt is for clients whose storage requires the wrapper and scrubber.
const (
	RewritePrompt Flow = "rewrite-prompt"
	ObservePrompt Flow = "observe-prompt"
	PreTool       Flow = "pre-tool"
	PostTool      Flow = "post-tool"
)

// Event must provide a payload-independent Block for every blockable event.
// It must return a valid denial even when Parse or the normal encoder fails.
type Event struct {
	Parse func([]byte) (Request, error)
	Block func(string) []byte
	Flow  Flow
}

// Request carries the harness session, tool call identifier and decoded text.
// Encode can close over the parsed envelope to preserve unrelated fields.
// Bind Destination to the actual target; use ExternalSend for unknown tools.
// Operation, when set, is the whole tool input (decoded, re-encoded JSON):
// pre-tool policy checks it all (decision 49) before restoring only Text.
type Request struct {
	Destination             exitcheck.Destination
	Encode                  func(Response) ([]byte, error)
	Session                 engine.Session
	CallID, Text, Operation string
}

// Response separates optional replacement text from the two notice channels.
// A pre-tool replacement is plaintext for execution ONLY, never for a log.
type Response struct {
	Replacement   *string `json:"-"`
	Context, User string
}

// Stub supplies discovery only. It cannot install or handle events.
type Stub struct {
	Capabilities            Profile
	DirectoryEnv, Directory string
	Files                   []string
}

// Profile reports the known limitations even before installation.
func (s Stub) Profile() Profile { return s.Capabilities }

// Installed detects the CLI executable, not an abandoned config directory.
func (s Stub) Installed() bool {
	_, err := exec.LookPath(s.Capabilities.Name)
	return err == nil
}

// ConfigPaths respects the native directory override.
func (s Stub) ConfigPaths() ([]string, error) {
	dir := os.Getenv(s.DirectoryEnv)
	if dir == "" {
		home, err := os.UserHomeDir()
		if err != nil {
			return nil, err
		}
		dir = filepath.Join(home, s.Directory)
	}
	paths := make([]string, len(s.Files))
	for i, file := range s.Files {
		paths[i] = filepath.Join(dir, file)
	}
	return paths, nil
}

// ErrDisconnected indicates an adapter without a working integration.
var ErrDisconnected = errors.New("harness not connected")

// Configure never writes placeholder hooks.
func (Stub) Configure(File, Route) ([]byte, error) { return nil, ErrDisconnected }
