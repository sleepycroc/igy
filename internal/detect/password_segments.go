package detect

import (
	"regexp"
	"strings"

	"github.com/sleepycroc/igy/internal/exitcheck"
)

var (
	marker = regexp.MustCompile(`(?i)(?:^|[\s"'\x60(;|])(?:` +
		`(--[\w-]*` + exitcheck.LongOption + `(?:=|[ \t]+))|` +
		`((?:proxy-)?authorization:[ \t]*(?:bearer|basic)[ \t]+)|` +
		`((?:비번|비밀번호|패스워드|pw)(?:은|는|:))|(password[ \t]+is[ \t]+)|pw[ \t]+)`)
	optionToken = regexp.MustCompile(`(?:^|[\s"'(;|])--?\w`)
	initialWord = regexp.MustCompile(`^[A-Z][A-Za-z]*(?:[ \t]|$)`)
	program     = regexp.MustCompile(`^(?:psql|mysql|mariadb|redis-cli|docker|podman|kubectl|client|curl|` +
		`node|npm|npx|yarn|pnpm|python3?|pip|ruby|bundle|go|java|cargo|make|bash|sh|zsh|deno|bun|php)(?:[ \t]|$)`)
	// A bare flag definition can be help text without final punctuation.
	// Require both a definition verb and a type, never just two words.
	flagHelp = regexp.MustCompile(`(?i)^[ \t]*--[\w-]+[ \t]+(?:accepts|expects|takes|requires)[ \t]+` +
		`(?:strings?|integers?|numbers?|paths?|values?|arguments?|parameters?)[.!?]?\s*$`)
	// Example labels belong to the prose, not code or an option argument
	// such as "-h example". Keep the surrounding sentence for trailing labels.
	argument   = regexp.MustCompile(`\x60[^\x60]*\x60|(?:^|[ \t])--?[\w-]+(?:=|[ \t]+)(?:"[^"]*"|'[^']*'|[^ \t\r\n]+)`)
	exampleCue = regexp.MustCompile(`(?i)(?:^|[\s"'\x60(:,;\[])(?:` +
		`(?:examples?|sample|for[ \t]+instance|such[ \t]+as)(?:$|[\s"'\x60,;:!?)\]]|\.(?:\s|$))|` +
		abbreviation + `|예시|예를[ \t]+들어|예:)`)
	// Consume code spans and abbreviations without treating their periods as stops.
	sentenceStop = regexp.MustCompile(`(?i)\x60[^\x60]*\x60|` + abbreviation + `|([.!?]["']*(?:[ \t]+|$))`)
)

const abbreviation = `\be\.g\.`

func labeledExample(sentence string) bool {
	prose := strings.TrimSpace(argument.ReplaceAllString(sentence, " "))
	cue := exampleCue.FindStringIndex(prose)
	return cue != nil && (cue[0] == 0 || sentenceLike(sentence) || strings.HasSuffix(prose[:cue[1]], ":"))
}

func exampleSentences(line string) []span {
	if flagHelp.MatchString(line) {
		return []span{{0, len(line)}}
	}
	if !exampleCue.MatchString(line) {
		return nil
	}
	var examples []span
	start := 0
	for _, m := range sentenceStop.FindAllStringSubmatchIndex(line, -1) {
		if m[2] < 0 {
			continue
		}
		if labeledExample(line[start:m[1]]) {
			examples = append(examples, span{start, m[1]})
		}
		start = m[1]
	}
	if labeledExample(line[start:]) {
		examples = append(examples, span{start, len(line)})
	}
	return examples
}

// Backticks isolate command syntax, but not the surrounding sentence's
// example label. Both scans use byte offsets relative to the original line.
func (s *scan) passwordLine(line string, offset int) {
	matches := marker.FindAllStringSubmatchIndex(line, -1)
	if len(matches) == 0 {
		return
	}
	examples := exampleSentences(line)
	start, code := 0, false
	for segment := range strings.SplitSeq(line, "`") {
		end := start + len(segment)
		command := code || commandSegment(segment, start == 0)
		for len(matches) > 0 && matches[0][1] <= end {
			m := matches[0]
			matches = matches[1:]
			for len(examples) > 0 && examples[0].End < m[1] {
				examples = examples[1:]
			}
			site := passwordSite{syntax: markerSyntax(line, m, command)}
			site.example = site.syntax != headerValue && len(examples) > 0 && examples[0].Start < m[1]
			// Segments decide strength only. A quoted value may contain
			// backticks, or the next code span may itself be the value.
			s.passwordValue(line[m[1]:], offset+m[1], site)
		}
		start, code = end+1, !code
	}
}

func markerSyntax(line string, m []int, command bool) valueContext {
	switch {
	case m[2] >= 0:
		if line[m[1]-1] == '=' {
			return attachedValue
		}
		if command {
			return commandValue
		}
		return optionValue
	case m[4] >= 0:
		return headerValue
	case m[6] >= 0:
		return koreanValue
	case m[8] >= 0:
		return englishValue
	default:
		return chatValue
	}
}

func commandSegment(segment string, lineStart bool) bool {
	text := strings.TrimSpace(segment)
	if program.MatchString(text) || len(optionToken.FindAllStringIndex(text, 2)) == 2 {
		return true
	}
	// Only a line's first word can introduce an unknown executable.
	// Text resuming after a code span is still part of the sentence.
	if lineStart && !strings.HasPrefix(text, "-") && strings.Contains(text, "--") {
		text = argument.ReplaceAllString(text, " ")
	}
	return !sentenceLike(text)
}

func sentenceLike(segment string) bool {
	text := strings.TrimRight(strings.TrimSpace(segment), `"'`)
	return initialWord.MatchString(text) || text != "" && strings.ContainsAny(text[len(text)-1:], ".!?")
}
