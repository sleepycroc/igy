package detect

import (
	"regexp"
	"slices"
	"strings"
)

var (
	quoted   = regexp.MustCompile(`^(?:"(?:\\.|[^"\\\r\n]|"[\pL\pN])*"|'(?:\\.|[^'\\\r\n])*'|\x60[^\x60\r\n]*\x60)`)
	nonValue = regexp.MustCompile(`^(?:\$\{|\\\r?\n)`)
	content  = regexp.MustCompile(`[\pL\pN]`)
)

type valueContext int

const (
	assignmentValue valueContext = iota
	optionValue
	commandValue
	attachedValue
	headerValue
	yamlValue
	memberValue
	chatValue
	englishValue
	koreanValue
	literalValue
)

// ContextCandidates returns only the source spans of contextual credentials.
// Import and explicit add continue to use Detect and never run this pass.
func ContextCandidates(text string, opts Options) []Finding {
	values := ContextValues(text, opts)
	if len(values) == 0 {
		return nil
	}
	hits := make([]Finding, len(values))
	for i, candidate := range values {
		hits[i] = candidate.Finding
	}
	return hits
}

func plainContext(text string, opts Options) []Finding {
	s := scan{text: text, opts: opts}
	s.passwordMembers()
	s.passwordArguments()
	s.passwordElements()
	if strings.Contains(text, "://") {
		s.urlPasswords()
	}
	if strings.Contains(s.text, "?") {
		s.queryPasswords()
	}
	offset := 0
	for line := range strings.SplitSeq(s.text, "\n") {
		if strings.Contains(line, "=") {
			s.assignments(strings.TrimSuffix(line, "\r"), offset)
		}
		// Keep the line break so a shell continuation is not a literal password.
		s.passwordLine(s.text[offset:min(offset+len(line)+1, len(s.text))], offset)
		offset += len(line) + 1
	}
	if strings.ContainsAny(text, "$%<⟦") {
		s.exclude(contextReference.FindAllStringIndex(text, -1), func(candidate) bool { return true })
	}
	// Apply this to all contextual paths, including serialized assignments
	// that bypass passwordValue. Never filter the original detector pass.
	s.matches = slices.DeleteFunc(s.matches, func(hit candidate) bool {
		return !content.MatchString(text[hit.Start:hit.End])
	})
	return s.resolve()
}

// AddContext preserves every existing candidate, including overlapping
// registrations and their encoded spellings. Never widen a partial match.
func AddContext(text string, existing, extra []Finding) []Finding {
	if len(extra) == 0 {
		return existing
	}
	if len(existing) == 0 && len(extra) == 1 {
		return extra
	}
	occupied := make([]bool, len(text))
	owners := make(map[string]Finding, len(existing))
	for _, hit := range existing {
		for i := hit.Start; i < hit.End; i++ {
			occupied[i] = true
		}
		value := text[hit.Start:hit.End]
		if first, ok := owners[value]; !ok || hit.Start < first.Start {
			owners[value] = hit
		}
	}
	// An assignment inside a quoted member is only visible on this
	// pass in scrub and hooks. Reserve its KEY before a sibling option
	// can claim the same spelling, but never displace an original.
	firstExtra := len(existing)
	for _, hit := range extra {
		if slices.Contains(occupied[hit.Start:hit.End], true) {
			continue
		}
		existing = append(existing, hit)
		if hit.Type == Key {
			value := text[hit.Start:hit.End]
			if _, ok := owners[value]; !ok {
				owners[value] = hit
			}
		}
	}
	for i := firstExtra; i < len(existing); i++ {
		hit := existing[i]
		// MaskOwner keeps the first registration. An earlier contextual
		// occurrence must therefore use the original finding's identity.
		if owner, ok := owners[text[hit.Start:hit.End]]; ok {
			owner.Start, owner.End = hit.Start, hit.End
			existing[i] = owner
		}
	}
	return existing
}

type passwordSite struct {
	syntax  valueContext
	quote   byte
	example bool
}

func (s *scan) passwordValue(raw string, offset int, site passwordSite) {
	value := strings.TrimLeft(raw, " \t")
	start := offset + len(raw) - len(value)
	switch {
	case site.quote != 0:
		// The assignment scanner already isolated the quoted content.
		value, start = raw, offset
	case site.syntax != literalValue && value != "" && strings.ContainsAny(value[:1], "\"'`"):
		literal := quoted.FindString(value)
		if literal == "" {
			return
		}
		site.quote, value = literal[0], literal[1:len(literal)-1]
		start++
	default:
		value = unquotedPassword(value, site.syntax)
	}
	if eligible := site.eligiblePassword(value, raw[start-offset+len(value):]); eligible != "" {
		s.add(Password, span{start, start + len(eligible)}, generic)
	}
}
