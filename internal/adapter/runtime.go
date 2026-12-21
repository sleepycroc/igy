package adapter

import (
	"context"
	"errors"
	"os"
	"strconv"
	"strings"

	"github.com/sleepycroc/igy/internal/engine"
)

// Metadata encodes transport metadata without claiming a prompt notice or
// consuming a tool receipt.
const Metadata Flow = "metadata"

// Runtime borrows the unlocked engine for one hook invocation.
type Runtime struct {
	Engine      *engine.Engine
	LockReceipt func(*os.File) error
	result      *os.File
	Home        string
	Profile     Profile
	reservation string
}

// Handle only returns a complete wire response. The caller must discard the
// bytes and use Event.Block on any error, including vault unlock/close errors.
// Always call Finish after attempting to write the response.
func (r *Runtime) Handle(ctx context.Context, event Event, req Request) ([]byte, error) {
	if req.Encode == nil || r.Engine == nil {
		return nil, errInvalidEvent
	}
	// Native IDs are local to each assistant. An empty session deliberately
	// disables deduplication, including the protocol marker.
	if req.Session != "" {
		// Either component may contain colons. Frame the name by byte length.
		name := r.Profile.Name
		req.Session = engine.Session(strconv.Itoa(len(name)) + ":" + name + ":" + string(req.Session))
	}
	switch event.Flow {
	case Metadata:
		return req.Encode(Response{})
	case PreTool:
		return r.restore(ctx, event, req)
	case RewritePrompt, ObservePrompt, PostTool:
		return r.mask(ctx, event.Flow, req)
	default:
		return nil, errInvalidEvent
	}
}

var errInvalidEvent = errors.New("invalid hook event")

func (r *Runtime) restore(ctx context.Context, event Event, req Request) ([]byte, error) {
	if r.Profile.Restore != Hook || req.Destination == nil || event.Block == nil {
		return nil, errInvalidEvent
	}
	if denial, err := r.checkOperation(ctx, event, req); denial != nil || err != nil {
		return denial, err
	}
	result, err := r.Engine.Restore(ctx, req.Session, req.Destination, req.Text)
	if err != nil {
		return nil, err
	}
	notice := strings.Join(result.Notices, "\n")
	if result.Block != nil {
		return event.Block(notice), nil
	}
	if notice == "" {
		return req.Encode(Response{})
	}
	// Defer the notice until the corresponding result, not the next result.
	// Without a correlation key, deliver it on this call instead.
	resp := Response{Replacement: &result.Text}
	deferNotice := req.Session != "" && req.CallID != "" && r.hasPostTool()
	if !deferNotice {
		resp.Context, resp.User = notice, notice
	}
	wire, err := req.Encode(resp)
	if err != nil {
		return nil, err
	}
	if deferNotice {
		path := r.receipt(req)
		if err = publish(path, []byte(notice), false); err != nil {
			return nil, err
		}
		r.reservation = path
	}
	return wire, nil
}

// checkOperation applies credential context elsewhere in the call to Text
// too. It returns a denial, or nil when the whole operation may proceed.
func (r *Runtime) checkOperation(ctx context.Context, event Event, req Request) ([]byte, error) {
	if req.Operation == "" {
		return nil, nil
	}
	whole, err := r.Engine.Restore(ctx, req.Session, req.Destination, req.Operation)
	if err != nil || whole.Block == nil {
		return nil, err
	}
	return event.Block(strings.Join(whole.Notices, "\n")), nil
}

// Finish consumes a result receipt only after a complete normal response.
// Failure releases a pre-tool reservation but preserves a post-tool receipt.
func (r *Runtime) Finish(delivered bool) error {
	if !delivered && r.reservation != "" {
		return os.Remove(r.reservation)
	}
	f := r.result
	if f == nil {
		return nil
	}
	if !delivered {
		return f.Close()
	}
	// Mark consumed under lock: another reader may already have opened
	// this inode before we close and unlink it.
	if err := f.Truncate(0); err != nil {
		return errors.Join(err, f.Close())
	}
	return errors.Join(f.Close(), os.Remove(f.Name()))
}

func (r *Runtime) hasPostTool() bool {
	for _, event := range r.Profile.Events {
		if event.Flow == PostTool {
			return true
		}
	}
	return false
}

func (r *Runtime) mask(ctx context.Context, flow Flow, req Request) ([]byte, error) {
	source := engine.UserInput
	if flow == PostTool {
		source = engine.ToolOutput
	}
	result, err := r.Engine.Mask(ctx, req.Session, source, req.Text)
	if err != nil {
		return nil, err
	}
	info, err := r.Engine.Annotate(ctx, req.Session, result.Text)
	if err != nil {
		return nil, err
	}
	lines := append(result.Notices, info...)
	resp := Response{}
	if flow != ObservePrompt {
		resp.Replacement = &result.Text
	} else if req.Text != result.Text {
		lines = append(lines, "[igy] prompt unchanged in storage; use igy run and scrub session logs.")
	}
	if flow == PostTool {
		restored, takeErr := r.restored(req)
		if takeErr != nil {
			return nil, takeErr
		}
		if restored != "" {
			lines = append(lines, restored)
		}
	}
	resp.User = strings.Join(lines, "\n")
	if flow != PostTool {
		first, claimErr := r.firstPrompt(req.Session)
		if claimErr != nil {
			return nil, claimErr
		}
		if first {
			lines = append([]string{engine.ProtocolLine}, lines...)
		}
	}
	resp.Context = strings.Join(lines, "\n")
	return req.Encode(resp)
}
