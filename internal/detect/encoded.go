package detect

import (
	"encoding/base64"
	"regexp"
	"strings"
)

// Match complete fields before looking for bare alphabet runs. The first
// capture distinguishes explicit labels from ordinary URL parameters; the
// second contains only the value. Consume paths without crossing delimiters.
const (
	label      = `;base64,|(?:[?#&]|\b)(?:base64|b64)["']?[ \t]*[:=][ \t]*["']?`
	parameter  = `[?#&](?:[\w.-]+=)?`
	fieldValue = `[^\s"'<>?#,;&]+`
	pathStart  = `(?:[a-z][a-z0-9+.-]*://|/)`
)

var (
	encodedRun = regexp.MustCompile(`(?i)(?:(` + label + `)|` + parameter + `)(` + fieldValue + `)|` +
		pathStart + fieldValue + `|[a-z0-9+/]{8,}={0,2}`)
	plainNumber     = regexp.MustCompile(`^\+?[\d().[:space:]-]+$`)
	routeNumber     = regexp.MustCompile(`/\+?\d{7,19}(?:/|$)`)
	numberSuffix    = regexp.MustCompile(`[+/]\d{7,19}$`)
	letter          = regexp.MustCompile(`[A-Za-z]`)
	strictBase64    = base64.StdEncoding.Strict()
	strictRawBase64 = base64.RawStdEncoding.Strict()
)

func encodedSpans(text string) [][]int {
	runs := encodedRun.FindAllStringSubmatchIndex(text, -1)
	spans := runs[:0]
	for _, m := range runs {
		bounds := m[:2]
		if m[4] >= 0 {
			bounds = m[4:6]
		}
		value := text[bounds[0]:bounds[1]]
		switch {
		case plainNumber.MatchString(value):
			// Entire decimal numbers can round-trip as Base64, even cards
			// with valid checksums. A label alone must not hide them.
			continue
		case m[2] >= 0:
			// A named payload may start with '/' or end in a whole number.
		case !letter.MatchString(value):
			continue
		case m[4] >= 0:
			// Hash routes and redirects can be relative or slash-rooted.
			if routeNumber.MatchString(value) {
				continue
			}
		default:
			if strings.HasPrefix(value, "/") || strings.Contains(value, "://") ||
				numberSuffix.MatchString(value) || !strings.ContainsAny(value, "+/") {
				continue
			}
		}
		encoding := strictRawBase64
		if strings.HasSuffix(value, "=") {
			encoding = strictBase64
		}
		decoded, err := encoding.DecodeString(value)
		if err == nil && encoding.EncodeToString(decoded) == value {
			spans = append(spans, bounds)
		}
	}
	return spans
}
