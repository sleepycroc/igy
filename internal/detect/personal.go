package detect

import (
	"encoding/base64"
	"regexp"
	"slices"
	"strings"
	"time"
)

const (
	// Apostrophes inside atoms belong to the address, unlike surrounding
	// quotes. Reserve '=' for assignments such as EMAIL=user@example.org.
	atom  = "[a-z0-9!#$%&*+/?^_`{|}~-]+"
	local = atom + `(?:'+` + atom + `)*`
	host  = `[a-z0-9](?:[a-z0-9-]*[a-z0-9])?`
)

var (
	emailPattern = regexp.MustCompile(`(?i)` + local + `(?:\.` + local + `)*@(?:` + host + `\.)+[a-z]{2,}\b`)
	koreanPhone  = regexp.MustCompile(`(?:\b0|\+8[ .-]?2[ .-]?)` +
		`(?:1[016789]|2|3[1-3]|4[1-4]|5[1-5]|6[1-4]|70)[ .-]?\d{3,4}[ .-]?\d{4}\b`)
	international = regexp.MustCompile(`\+[1-9](?:[ .-]?\d){6,14}\b`)
	rrnPattern    = regexp.MustCompile(`\b\d{6}[- ]?[1-4]\d{6}\b`)
	digitGroup    = regexp.MustCompile(`\b\d+\b`)
	uuid          = regexp.MustCompile(`(?i)\b[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}\b`)
	// Treat slash-rooted redirects and hash routes as paths too. Stop at
	// field boundaries so a following query or CSV payload is independent.
	encodedRun      = regexp.MustCompile(`(?i)(?:[a-z][a-z0-9+.-]*://|/)[^\s"'<>?#,&]+|[a-z0-9+/]{8,}={0,2}`)
	numberSuffix    = regexp.MustCompile(`[+/]\d{7,19}$`)
	letter          = regexp.MustCompile(`[A-Za-z]`)
	strictBase64    = base64.StdEncoding.Strict()
	strictRawBase64 = base64.RawStdEncoding.Strict()
	separators      = strings.NewReplacer("-", "", " ", "", ".", "")
)

func (s *scan) personal() {
	if strings.Contains(s.text, "@") {
		for _, m := range emailPattern.FindAllStringIndex(s.text, -1) {
			if m[0] == 0 || !strings.ContainsAny(s.text[m[0]-1:m[0]], ".@") {
				s.add(Email, span{m[0], m[1]}, specific)
			}
		}
	}
	for _, m := range koreanPhone.FindAllStringIndex(s.text, -1) {
		s.add(Phone, span{m[0], m[1]}, specific)
	}
	for _, m := range international.FindAllStringIndex(s.text, -1) {
		digits := separators.Replace(s.text[m[0]:m[1]])
		// Only the national grammar can decide where a +82 number ends.
		if !strings.HasPrefix(digits, "+82") {
			s.add(Phone, span{m[0], m[1]}, specific)
		}
	}
	for _, m := range rrnPattern.FindAllStringIndex(s.text, -1) {
		digits := separators.Replace(s.text[m[0]:m[1]])
		// The gender digit selects the century. Since October 2020
		// the remaining digits need not include a checksum.
		century := "19"
		if digits[6] >= '3' {
			century = "20"
		}
		if _, err := time.Parse("20060102", century+digits[:6]); err == nil {
			s.add(RRN, span{m[0], m[1]}, specific)
		}
	}
	s.cards()
}

// Run after registration so even a formatted value that needs normalization
// gets a chance to match the vault before any heuristic can discard it.
func (s *scan) excludeNumbers() {
	if !slices.ContainsFunc(s.matches, numeric) {
		return
	}
	// Word boundaries already exclude digits within contiguous hex. Dashes
	// in UUIDs and the Base64 alphabet's + and / create false boundaries.
	if strings.Contains(s.text, "-") {
		s.exclude(uuid.FindAllStringIndex(s.text, -1), numeric)
	}
	if strings.ContainsAny(s.text, "+/") {
		runs := encodedRun.FindAllStringIndex(s.text, -1)
		payloads := slices.DeleteFunc(runs, func(bounds []int) bool {
			raw := s.text[bounds[0]:bounds[1]]
			// A path segment or a phone following a label can round-trip
			// as raw Base64. Decodability alone is not evidence of a blob.
			if strings.HasPrefix(raw, "/") || strings.Contains(raw, "://") || numberSuffix.MatchString(raw) {
				return true
			}
			if !strings.ContainsAny(raw, "+/") || !letter.MatchString(raw) {
				return true
			}
			encoding := strictRawBase64
			if strings.HasSuffix(raw, "=") {
				encoding = strictBase64
			}
			_, err := encoding.DecodeString(raw)
			return err != nil
		})
		s.exclude(payloads, numeric)
	}
}

func numeric(m candidate) bool {
	return m.Type == Phone || m.Type == Card || m.Type == RRN
}

// A separator can also separate two independent numbers. Test every
// complete group boundary within the 19-digit limit before resolving spans.
func (s *scan) cards() {
	groups := digitGroup.FindAllStringIndex(s.text, -1)
	for i, first := range groups {
		start := first[0]
		if s.text[start] < '2' || s.text[start] > '6' {
			continue
		}
		end := start
		var digits []byte
		for _, group := range groups[i:] {
			gap := s.text[end:group[0]]
			if gap != "" && gap != " " && gap != "-" {
				break
			}
			if len(digits)+group[1]-group[0] > 19 {
				break
			}
			end = group[1]
			digits = append(digits, s.text[group[0]:end]...)
			if len(digits) >= 13 && knownIssuer(string(digits)) && luhn(string(digits)) {
				s.add(Card, span{start, end}, specific)
			}
		}
	}
}

func knownIssuer(digits string) bool {
	n := len(digits)
	two, four := digits[:2], digits[:4]
	switch {
	case digits[0] == '4': // Visa
		return n == 13 || n == 16 || n == 19
	case two >= "51" && two <= "55", four >= "2221" && four <= "2720": // Mastercard
		return n == 16
	case two == "34", two == "37": // American Express
		return n == 15
	case digits[:3] >= "300" && digits[:3] <= "305", two == "36", two == "38", two == "39":
		return n == 14
	case four == "6011", two == "65", digits[:3] >= "644" && digits[:3] <= "649",
		two == "62", four >= "3528" && four <= "3589": // Discover, UnionPay, JCB
		return n >= 16
	}
	return false
}

func luhn(digits string) bool {
	sum := 0
	for i := range len(digits) {
		n := int(digits[i] - '0')
		if (len(digits)-i)%2 == 0 {
			n *= 2
			if n > 9 {
				n -= 9
			}
		}
		sum += n
	}
	return sum%10 == 0
}
