package proxy

import (
	"context"
	"encoding/json"
	"strings"

	"github.com/sleepycroc/igy/internal/exitcheck"
	"github.com/sleepycroc/igy/internal/token"
)

const failed = "[igy] blocked: could not verify the complete call. Check arguments and vault access before retrying."

func destination(name string, args object) exitcheck.Destination {
	switch strings.ToLower(name) {
	case "bash", "shell", "exec", "exec_command", "shell_command", "run_command", "powershell":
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
	fn, args, encoded := x.arguments(call)
	name := str(fn["name"])
	if args == nil || name == "" || len(token.Scan(name)) != 0 {
		return failed, false
	}
	dst := destination(name, obj(args))
	result, line, ok := x.restoreArgs(ctx, dst, args)
	if !ok {
		return line, false
	}
	if encoded {
		data, marshalErr := json.Marshal(result)
		if marshalErr != nil {
			return failed, false
		}
		fn["arguments"] = string(data)
	} else {
		fn["input"] = result
	}
	return line, true
}

func (x *exchange) arguments(call object) (object, any, bool) {
	switch x.path {
	case messages:
		if args := obj(call["input"]); args != nil {
			return call, args, false
		}
		return nil, nil, false
	case chat:
		if nested, ok := call["function"]; ok {
			call = obj(nested)
		}
	case responses:
		if call["type"] == "custom_tool_call" && str(call["input"]) != "" {
			return call, call["input"], false
		}
	}
	args, err := decode(strings.NewReader(str(call["arguments"])))
	if err != nil || obj(args) == nil {
		return nil, nil, false
	}
	return call, args, true
}

// An ambiguous split (including a separator in a vault value) fails closed.
// Never touch the AI-output timestamps of a prefix before checking the rest.
func (x *exchange) restoreArgs(ctx context.Context, dst exitcheck.Destination, args any) (any, string, bool) {
	const sep = "\n\x00\n"
	var fields []string
	_, err := walk(args, func(s string) (string, error) {
		if strings.Contains(s, sep) {
			return "", errWire
		}
		fields = append(fields, s)
		return s, nil
	})
	if err != nil {
		return nil, failed, false
	}
	// Standalone placeholders are defined per field. Check token-free
	// fields before combining them; these cannot touch restore timestamps.
	for _, field := range fields {
		if len(fields) == 1 || strings.ContainsAny(field, "⟦⟧") {
			continue
		}
		check, checkErr := x.engine.Restore(ctx, x.session, dst, field)
		if checkErr != nil {
			return nil, failed, false
		}
		if check.Block != nil {
			return nil, strings.Join(check.Notices, "\n"), false
		}
	}
	r, err := x.engine.Restore(ctx, x.session, dst, strings.Join(fields, sep))
	if err != nil {
		return nil, failed, false
	}
	line := strings.Join(r.Notices, "\n")
	if r.Block != nil {
		return nil, line, false
	}
	if len(fields) == 0 {
		return args, "", true
	}
	values := strings.Split(r.Text, sep)
	if len(values) != len(fields) {
		return nil, failed, false
	}
	result, err := walk(args, func(string) (string, error) {
		if len(values) == 0 {
			return "", errWire
		}
		v := values[0]
		values = values[1:]
		return v, nil
	})
	if err != nil || len(values) != 0 {
		return nil, failed, false
	}
	return result, line, true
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
