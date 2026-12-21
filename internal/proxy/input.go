package proxy

import (
	"strings"

	"github.com/sleepycroc/igy/internal/exitcheck"
	"github.com/sleepycroc/igy/internal/token"
)

// A parsed input remembers where to write the checked payload. Native
// action/operation objects are not encoded function arguments.
type toolInput struct {
	owner       object
	value       any
	name, field string
}

func containerShell(item object) bool {
	switch obj(item["environment"])["type"] {
	case "container_reference", "container_auto":
		return true
	default:
		return false
	}
}

// Provider-run items describe work already performed remotely. They are
// never an execution boundary. Unrecognized call forms still fail closed.
func (x *exchange) clientCall(item object) bool {
	switch item["type"] {
	case "web_search_call", "file_search_call", "code_interpreter_call", "image_generation_call", "mcp_call":
		return false
	case "tool_search_call":
		return item["execution"] != "server"
	case "shell_call":
		if item["environment"] != nil {
			return !containerShell(item)
		}
		return !x.hostedShell
	default:
		return strings.HasSuffix(str(item["type"]), "_call")
	}
}

func (x *exchange) arguments(call object) toolInput {
	switch x.path {
	case messages:
		if obj(call["input"]) != nil {
			return toolInput{call, call["input"], str(call["name"]), "input"}
		}
		return toolInput{}
	case chat:
		if call["type"] == "custom" || call["custom"] != nil {
			if call["function"] != nil {
				return toolInput{}
			}
			return customInput(obj(call["custom"]))
		}
		if nested, ok := call["function"]; ok {
			call = obj(nested)
		}
	case responses:
		return responseInput(call)
	}
	return functionInput(call)
}

func responseInput(call object) toolInput {
	switch call["type"] {
	case "custom_tool_call":
		return customInput(call)
	case "shell_call", "local_shell_call":
		action := obj(call["action"])
		if len(list(action["commands"])) == 0 && len(list(action["command"])) == 0 {
			return toolInput{}
		}
		return toolInput{call, action, "shell", "action"}
	case "apply_patch_call":
		return toolInput{call, call["operation"], "apply_patch", "operation"}
	case "function_call":
		return functionInput(call)
	default:
		return toolInput{}
	}
}

func functionInput(call object) toolInput {
	args, err := decode(strings.NewReader(str(call["arguments"])))
	if err != nil || obj(args) == nil {
		return toolInput{}
	}
	return toolInput{call, args, str(call["name"]), "arguments"}
}

func customInput(call object) toolInput {
	if str(call["input"]) == "" {
		return toolInput{}
	}
	return toolInput{call, call["input"], str(call["name"]), "input"}
}

func (in toolInput) destinations() []exitcheck.Destination {
	args := obj(in.value)
	if !strings.EqualFold(in.name, "apply_patch") {
		return []exitcheck.Destination{destination(in.name, args)}
	}
	if in.field == "operation" {
		if str(args["path"]) == "" {
			return nil
		}
		switch args["type"] {
		case "create_file", "update_file":
			if _, ok := args["diff"].(string); !ok {
				return nil
			}
		case "delete_file":
		default:
			return nil
		}
	}
	var paths []string
	if path := str(args["path"]); path != "" {
		paths = append(paths, path)
	}
	headers := []string{"*** Add File: ", "*** Delete File: ", "*** Update File: ", "*** Move to: "}
	for _, patch := range []string{str(in.value), str(args["patch"]), str(args["input"]), str(args["diff"])} {
		for line := range strings.SplitSeq(patch, "\n") {
			for _, prefix := range headers {
				if path, ok := strings.CutPrefix(strings.TrimSpace(line), prefix); ok {
					paths = append(paths, path)
				}
			}
		}
	}
	// A multi-file operation is indivisible. Every target must permit the
	// complete payload; a second, less restrictive path must never win.
	targets := make([]exitcheck.Destination, 0, len(paths))
	for _, path := range paths {
		if path == "" || len(token.Scan(path)) != 0 {
			return nil
		}
		targets = append(targets, exitcheck.File(path))
	}
	return targets
}
