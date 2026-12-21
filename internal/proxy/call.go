package proxy

import (
	"context"
	"encoding/json"
	"maps"
	"slices"
	"strings"

	"github.com/sleepycroc/igy/internal/exitcheck"
	"github.com/sleepycroc/igy/internal/token"
)

const failed = "[igy] blocked: could not verify the complete call. Check arguments and vault access before retrying."

func destination(name string, args object) exitcheck.Destination {
	switch strings.ToLower(name) {
	case "bash", "shell", "local_shell", "exec", "exec_command", "shell_command", "run_command", "powershell":
		return exitcheck.Command{}
	case "write", "edit", "multiedit", "write_file", "file_write", "edit_file", "create_file":
		var path string
		for _, k := range []string{"path", "file_path", "filePath", "filename"} {
			if v := str(args[k]); v != "" {
				if path != "" && path != v || len(token.Scan(v)) != 0 {
					return exitcheck.ExternalSend(name)
				}
				path = v
			}
		}
		return exitcheck.File(path)
	}
	return exitcheck.ExternalSend(name)
}

// Check decoded strings together, then let the JSON encoder escape restored
// values. Substitution directly into serialized JSON could inject new fields.
func (x *exchange) check(ctx context.Context, call object) (string, bool) {
	if x.mode == MaskOnly {
		return "", true
	}
	input := x.arguments(call)
	if input.value == nil || input.name == "" || len(token.Scan(input.name)) != 0 {
		return failed, false
	}
	targets := input.destinations()
	if len(targets) == 0 {
		return failed, false
	}
	result, line, ok := x.restoreArgs(ctx, targets, input.value)
	if !ok {
		return line, false
	}
	if input.field == "arguments" {
		data, marshalErr := json.Marshal(result)
		if marshalErr != nil {
			return failed, false
		}
		result = string(data)
	}
	input.owner[input.field] = result
	return line, true
}

// Check the complete object, including member names and credential positions.
// The resulting bytes are NOT JSON: a restored value may contain quotes.
// Only after approval substitute inside decoded strings, failing on collisions.
func (x *exchange) restoreArgs(ctx context.Context, targets []exitcheck.Destination, args any) (any, string, bool) {
	var wire strings.Builder
	enc := json.NewEncoder(&wire)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(args); err != nil {
		return nil, failed, false
	}
	block := failed
	replace := func(s string) (string, error) {
		res, err := x.engine.Restore(ctx, x.session, targets[0], s)
		if err != nil {
			return "", err
		}
		if res.Block != nil {
			block = strings.Join(res.Notices, "\n")
			return "", errWire
		}
		return res.Text, nil
	}
	if err := preflight(args, "", replace); err != nil {
		return nil, block, false
	}
	var line string
	for _, dst := range targets {
		r, checkErr := x.engine.Restore(ctx, x.session, dst, wire.String())
		if checkErr != nil {
			return nil, failed, false
		}
		line = strings.Join(r.Notices, "\n")
		if r.Block != nil {
			return nil, line, false
		}
	}
	if line == "" {
		return args, "", true
	}
	restore := func(s string) (string, error) {
		if !strings.ContainsAny(s, "⟦⟧") {
			return s, nil
		}
		return replace(s)
	}
	result, err := walk(args, restore, restore)
	if err != nil {
		return nil, block, false
	}
	return result, line, true
}

// Check decoded field boundaries before the whole-call policy pass. Only
// the classification input is trimmed; the original JSON is never rewritten.
// Keep handles out of this pass so it cannot restore a prefix of the call.
func preflight(value any, key string, check func(string) (string, error)) error {
	switch v := value.(type) {
	case object:
		for _, name := range slices.Sorted(maps.Keys(v)) {
			if err := preflight(v[name], name, check); err != nil {
				return err
			}
		}
	case []any:
		for _, item := range v {
			// An argv element is not a standalone secret field. Let the
			// shared whole-call check see its actual preceding option.
			if _, ok := item.(string); ok && (key == "command" || key == "argv" || key == "args") {
				continue
			}
			if err := preflight(item, key, check); err != nil {
				return err
			}
		}
	case string:
		return preflightText(key, v, check)
	}
	return nil
}

func preflightText(key, value string, check func(string) (string, error)) error {
	if !strings.ContainsAny(value, "⟦⟧") {
		if _, err := check(value); err != nil {
			return err
		}
	}
	before, _, _ := strings.Cut(value, "⟦")
	if key == "" || strings.ContainsAny(key, "⟦⟧") || strings.Contains(before, "⟧") {
		return nil
	}
	_, err := check(key + "=" + strings.TrimSpace(before))
	return err
}

func (x *exchange) display(ctx context.Context, s string) string {
	if x.mode == MaskOnly || !strings.ContainsAny(s, "⟦⟧") {
		return s
	}
	r, err := x.engine.Restore(ctx, x.session, exitcheck.Command{}, s)
	if err != nil {
		return failed
	}
	if r.Block != nil {
		return strings.Join(r.Notices, "\n")
	}
	return r.Text
}
