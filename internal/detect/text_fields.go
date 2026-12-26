package detect

import (
	"bytes"
	"encoding/json/jsontext"
	"regexp"
)

// JSONStrings locates quoted tokens in a validated JSON record.
var JSONStrings = regexp.MustCompile(`"(?:[^"\\]|\\.)*"`)

// TextField classifies a native string, not the message it might contain.
// Only explicitly identified body text and commands allow contextual replay.
type TextField uint8

// Field roles shared by native requests and stored transcripts.
const (
	Protocol TextField = iota
	FreeText
	Schema
	Arguments
	Command
)

// AllowsReplay reports whether the string itself carries text, not an envelope.
func (f TextField) AllowsReplay() bool {
	return f == FreeText || f == Command
}

// Member preserves schema ownership even when a property is itself named
// "text" or "command". Array items inherit their enclosing field.
func (f TextField) Member(name string) TextField {
	if f == Schema {
		return Schema
	}
	switch name {
	case "tools", "functions", "input_schema", "parameters", "properties", "required", "enum", "schema":
		return Schema
	case "content", "text", "prompt", "input", "output", "system", "instructions", "first_user_message":
		return FreeText
	case "command":
		return Command
	case "arguments":
		return Arguments
	default:
		if memberName.MatchString(name) {
			return FreeText // explicit credential field, not a bare metadata copy
		}
		return Protocol
	}
}

// StringFields indexes native JSON values by their closing byte offset.
// Keep duplicate fields distinct and never reserialize transcript records.
func (root TextField) StringFields(raw []byte) map[int]TextField {
	d := jsontext.NewDecoder(bytes.NewReader(raw), jsontext.AllowDuplicateNames(true))
	fields := make(map[int]TextField)
	stack := []TextField{root}
	field := root
	for d.PeekKind() != jsontext.KindInvalid {
		t, err := d.ReadToken()
		if err != nil {
			return nil
		}
		switch t.Kind() {
		case jsontext.KindBeginObject, jsontext.KindBeginArray:
			stack = append(stack, field)
		case jsontext.KindEndObject, jsontext.KindEndArray:
			stack = stack[:len(stack)-1]
		case jsontext.KindString:
			kind, n := d.StackIndex(d.StackDepth())
			if kind == jsontext.KindBeginObject && n%2 == 1 {
				field = stack[len(stack)-1].Member(t.String())
				continue
			}
			fields[int(d.InputOffset())] = field
		case jsontext.KindNull, jsontext.KindTrue, jsontext.KindFalse, jsontext.KindNumber, jsontext.KindInvalid:
		}
		field = stack[len(stack)-1]
	}
	return fields
}
