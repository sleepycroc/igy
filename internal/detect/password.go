package detect

import (
	"regexp"
	"slices"
	"strings"
)

var (
	quoted   = regexp.MustCompile(`^(?:"(?:\\.|[^"\\\r\n])*"|'(?:\\.|[^'\\\r\n])*'|\x60[^\x60\r\n]*\x60)`)
	nonValue = regexp.MustCompile(`^(?:\$\{|\\\r?\n)`)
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

// ContextCandidates finds additional credentials only. The engine calls it
// with the same number-free pieces as the original detectors. Import and
// explicit add continue to use Detect and never run this pass.
func ContextCandidates(text string, opts Options) []Finding {
	if opts.RegisteredOnly {
		return nil
	}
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
	return s.resolve()
}

// AddContext preserves every existing candidate, including overlapping
// registrations and their encoded spellings. Never widen a partial match.
func AddContext(text string, existing, extra []Finding) []Finding {
	if len(extra) == 0 {
		return existing
	}
	if len(existing) == 0 {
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
	for _, hit := range extra {
		if slices.Contains(occupied[hit.Start:hit.End], true) {
			continue
		}
		// MaskOwner keeps the first registration. An earlier contextual
		// occurrence must therefore use the original finding's identity.
		if owner, ok := owners[text[hit.Start:hit.End]]; ok {
			owner.Start, owner.End = hit.Start, hit.End
			hit = owner
		}
		existing = append(existing, hit)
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
	if site.syntax == memberValue && site.quote != 0 && s.memberCredentials(value, start) {
		return
	}
	if eligible := site.eligiblePassword(value, raw[start-offset+len(value):]); eligible != "" {
		s.add(Password, span{start, start + len(eligible)}, generic)
	}
}
