package detect

import (
	"cmp"
	"slices"
	"strings"
)

// Kind uses the token vocabulary without depending on the token package.
type Kind string

// Supported value types. Names require registration.
const (
	Key      Kind = "KEY"
	Password Kind = "PW"
	Phone    Kind = "PHONE"
	Email    Kind = "EMAIL"
	RRN      Kind = "RRN"
	Card     Kind = "CARD"
	Name     Kind = "NAME"
)

// Options supplies optional context and already-normalized registered values.
// Label describes the input's keys, e.g. "openai test". Normalize should wrap
// the caller's token normalizer for a single (kind, raw value), returning ""
// on invalid input. Without it, only literal and space-folded name matches
// are available for registered values. Passwords are always matched verbatim.
type Options struct {
	Normalize  func(Kind, string) string
	Filename   string
	Label      string
	Registered []Registered
	// SavedNumbersOnly excludes JSON numbers from heuristic discovery.
	SavedNumbersOnly bool
	// RegisteredOnly scans opaque wire data without discovering values.
	RegisteredOnly bool
}

// Finding identifies text[Start:End] by byte offset. Only keys have status
// and attribution. A finding never contains a copy of the matched value.
type Finding struct {
	Type             Kind
	Provider         string
	Purpose          string
	ProviderEvidence Evidence
	PurposeEvidence  Evidence
	Status           KeyStatus
	Start            int
	End              int
	Registered       bool
}

type span struct{ Start, End int }

type priority int

const (
	generic priority = iota
	specific
	registered
)

type candidate struct {
	Type Kind
	span
	rank priority
}

type scan struct {
	text    string
	matches []candidate
	numbers []span
	opts    Options
}

// Detect returns non-overlapping findings in source order. Registrations
// override specific formats, which override generic assignments. Within a
// tier, prefer longer matches, then earlier matches, then discovery order.
func Detect(text string, opts Options) []Finding {
	s := collect(text, opts)
	return s.resolve()
}

// Candidates returns all filtered matches before overlap ranking. Matches
// may overlap or repeat; callers must not assume source order.
func Candidates(text string, opts Options) []Finding {
	s := collect(text, opts)
	out := make([]Finding, len(s.matches))
	for i, m := range s.matches {
		out[i] = s.finding(m)
	}
	return out
}

func collect(text string, opts Options) scan {
	s := scan{text: text, opts: opts}
	if opts.SavedNumbersOnly {
		s.hideNumbers()
	}
	if !opts.RegisteredOnly {
		s.keys()
		s.personal()
	}
	s.text = text
	s.registered()
	s.excludeNumbers()
	if strings.ContainsAny(text, "$%<") || strings.Contains(text, "⟦") {
		s.exclude(referenceSpans(text), func(m candidate) bool { return m.Type == Key && m.rank == specific })
	}
	return s
}

// Heuristics must never suppress registered values. The regex returns
// ordered, disjoint spans, so the first one ending after Start suffices.
func (s *scan) exclude(spans [][]int, applies func(candidate) bool) {
	if len(spans) == 0 {
		return
	}
	s.matches = slices.DeleteFunc(s.matches, func(m candidate) bool {
		if m.rank == registered || !applies(m) {
			return false
		}
		i, _ := slices.BinarySearchFunc(spans, m.Start+1, func(bounds []int, start int) int {
			return cmp.Compare(bounds[1], start)
		})
		if i == len(spans) || spans[i][0] >= m.End {
			return false
		}
		return spans[i][0] <= m.Start && m.End <= spans[i][1]
	})
}

func (s *scan) add(kind Kind, pos span, rank priority) {
	if len(s.numbers) != 0 && s.partialNumber(pos) {
		return
	}
	s.matches = append(s.matches, candidate{kind, pos, rank})
}

func (s *scan) finding(m candidate) Finding {
	f := Finding{Type: m.Type, Start: m.Start, End: m.End, Registered: m.rank == registered}
	if f.Type == Key {
		s.describe(&f)
	}
	return f
}

func (s *scan) resolve() []Finding {
	if len(s.matches) == 0 {
		return nil
	}
	slices.SortStableFunc(s.matches, func(a, b candidate) int {
		return cmp.Or(cmp.Compare(b.rank, a.rank),
			cmp.Compare(b.End-b.Start, a.End-a.Start), cmp.Compare(a.Start, b.Start))
	})
	used := make([]bool, len(s.text))
	result := make([]Finding, 0, len(s.matches))
	for _, m := range s.matches {
		if slices.Contains(used[m.Start:m.End], true) {
			continue
		}
		for i := m.Start; i < m.End; i++ {
			used[i] = true
		}
		result = append(result, s.finding(m))
	}
	slices.SortFunc(result, func(a, b Finding) int { return cmp.Compare(a.Start, b.Start) })
	return result
}
