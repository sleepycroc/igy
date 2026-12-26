package proxy_test

import (
	"fmt"
	"regexp"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func pwNotices(handles ...string) string {
	lines := make([]string, 2*len(handles))
	for i, h := range handles {
		lines[i] = `\n[igy] masked: password in model-bound text -\u003e ` + h
		lines[len(handles)+i] = `\n[igy] token info: ` + h + ` = password`
	}
	return strings.Join(lines, "")
}

// Groups 68 and 69 have the same log rows in both modes. Each INFO row
// discovers a password before the existing key, then each DEBUG row adds
// just a password. Keep all later IDs tied to that discovery order.
func inlinePasswordWire(t *testing.T, row int, want string) string {
	t.Helper()
	switch {
	case row >= 108 && row < 120:
		id := 96 + 2*(row-108)
		value := fmt.Sprintf("firstFake%dzz", row+100)
		pw := fmt.Sprintf("⟦PW:#%d⟧", id)
		require.Contains(t, want, value)
		masked, info, ok := strings.Cut(pwNotices(pw), `\n[igy] token info:`)
		require.True(t, ok)
		return strings.NewReplacer(
			value, pw,
			fmt.Sprintf("⟦KEY:unknown_#%d⟧", row-12), fmt.Sprintf("⟦KEY:unknown_#%d⟧", id+1),
			`\n[igy] masked:`, masked+`\n[igy] masked:`,
			`\n[igy] token info:`, `\n[igy] token info:`+info+`\n[igy] token info:`,
		).Replace(want)
	case row >= 120 && row < 132:
		return strings.ReplaceAll(want, fmt.Sprintf("#%d⟧", row-12), fmt.Sprintf("#%d⟧", row))
	case row >= 132 && row < 144:
		end := `\"`
		if row >= 138 {
			end = `\\\"\"}`
		}
		value := fmt.Sprintf("漢字xyzABC%da", row+100) + end
		pw := fmt.Sprintf("⟦PW:#%d⟧", row)
		require.Contains(t, want, value)
		return strings.Replace(want, value, pw+end+pwNotices(pw), 1)
	case row >= 156 && row < 180:
		return strings.ReplaceAll(want, fmt.Sprintf("#%d⟧", row-36), fmt.Sprintf("#%d⟧", row-12))
	default:
		return want
	}
}

// #33 changes a small set of the fixed-seed conversations. Require exact
// wire bytes for those rows, not a general allowance for new handles. In
// particular, the neutral twin's card must revert to the original number.
var (
	escapedBreeze   = regexp.MustCompile(`fake\\+u0041Breeze`)
	escapedFortyTwo = regexp.MustCompile(`\\+u0034\\+u0032`)
)

func (d depthGroup) passwordVerdict(row [2]int, got string) (string, error) {
	const first, second = "⟦PW:#1⟧", "⟦PW:#2⟧"
	j := row[1]
	want, notices := d.Base[j], pwNotices(first)
	switch row {
	case [2]int{7, 10}, [2]int{7, 11}, [2]int{24, 1}:
		want = strings.ReplaceAll(want, "a,b", first)
		if row[0] == 24 {
			// The saved fakeBreeze (#0) follows the fresh password.
			const old = "⟦PW:#0⟧"
			want = strings.Replace(want, pwNotices(old), "", 1)
			notices = pwNotices(first, old)
		}
	case [2]int{22, 6}, [2]int{29, 8}:
		// A numeric sibling used to separate these passwords from their
		// names. Keep every number literal and the prior #0 notice intact.
		want = strings.ReplaceAll(d.BaseTwin[j], cardTwin, unsavedCard)
		if row[0] == 22 {
			want = strings.ReplaceAll(want, "a,b", second)
		} else {
			want = strings.NewReplacer(`fake\\u0041Breeze`, second, "fakeABreeze", second).Replace(want)
		}
		notices = pwNotices(second)
	case [2]int{96, 6}, [2]int{143, 0}:
		// Only the decoded value is learned, with one notice and one
		// identity across the serialized document and native metadata.
		want = strings.ReplaceAll(d.BaseTwin[j], cardTwin, unsavedCard)
		want = escapedBreeze.ReplaceAllString(want, first)
	case [2]int{96, 12}, [2]int{143, 14}:
		// The escaped spelling reappears as a member name.
		want = escapedBreeze.ReplaceAllString(want, first)
		if row[0] == 143 {
			// The name "[42]" also replays the password from row 5.
			want = strings.ReplaceAll(want, "[42]", "⟦PW:#3⟧")
			notices += pwNotices("⟦PW:#3⟧")
		}
	case [2]int{90, 7}:
		want = strings.ReplaceAll(d.BaseTwin[j], cardTwin, unsavedCard)
		want = strings.ReplaceAll(want, "fake,Breeze", second)
		notices = pwNotices(second)
	case [2]int{120, 4}:
		want = strings.NewReplacer(`fake\\/Breeze`, first, "fake/Breeze", first).Replace(want)
	case [2]int{123, 8}:
		want = strings.ReplaceAll(want, "fake,Breeze", second)
		notices = pwNotices(second)
	case [2]int{128, 13}:
		want = strings.ReplaceAll(want, "fake,Breeze", first)
	default:
		return d.numericPasswordVerdict(row, got)
	}
	return d.checkPasswordWire(j, d.withPasswordNotices(want, notices), got)
}

func (d depthGroup) numericPasswordVerdict(row [2]int, got string) (string, error) {
	const first, second = "⟦PW:#1⟧", "⟦PW:#2⟧"
	j := row[1]
	want, notices := d.Base[j], pwNotices(first)
	switch row {
	case [2]int{69, 10}, [2]int{69, 11}:
		// A decoded "42" beside 43 is safe to mask, even four layers in.
		want = strings.ReplaceAll(d.BaseTwin[j], cardTwin, unsavedCard)
		want = escapedFortyTwo.ReplaceAllString(want, first)
	case [2]int{69, 12}:
		// The previous decoded value reappears in a serialized name.
		want = strings.ReplaceAll(d.BaseTwin[j], cardTwin, unsavedCard)
		want = strings.ReplaceAll(want, "42", first)
	case [2]int{143, 5}:
		// The decoded Breeze registration precedes the email. The
		// password string "[42]" is new and its notice comes first.
		const pw = "⟦PW:#3⟧"
		masked, info, _ := strings.Cut(pwNotices(pw), `\n[igy] token info:`)
		want = strings.NewReplacer(
			"⟦EMAIL:#1⟧", "⟦EMAIL:#2⟧", "[42]", pw,
			`\n[igy] masked:`, masked+`\n[igy] masked:`,
			`\n[igy] token info:`, `\n[igy] token info:`+info+`\n[igy] token info:`,
		).Replace(want)
		return d.checkPasswordWire(j, want, got)
	case [2]int{84, 12}:
		// The nested password is the string "[42]", not a number token.
		// Restore the twin's original numbers and mask only that string.
		want = strings.ReplaceAll(d.BaseTwin[j], cardTwin, unsavedCard)
		want = strings.ReplaceAll(want, "[42]", first)
	case [2]int{22, 13}:
		// Preserve the "42" string and 42 number. The earlier "a,b"
		// registration and the seed's original notice still apply.
		want = strings.ReplaceAll(want, "a,b", second)
		notices = pwNotices(second)
	default:
		return d.verdict(j, got)
	}
	return d.checkPasswordWire(j, d.withPasswordNotices(want, notices), got)
}

func (d depthGroup) withPasswordNotices(want, notices string) string {
	field := `"messages":[`
	if d.Path == resp {
		field = `"input":[`
	}
	before, messages, _ := strings.Cut(want, field)
	return before + field + strings.Replace(messages, `","meta":`, notices+`","meta":`, 1)
}

func (d depthGroup) checkPasswordWire(j int, want, got string) (string, error) {
	if got == "" || holdsNumber(decodeAny(got), savedNumbers(d.Values)) {
		return "", fmt.Errorf("missing password response or exposed saved number: %s", got)
	}
	if got != want {
		return "", fmt.Errorf("password delta: want %s, got %s", want, got)
	}
	return "context password masked", structureKept(d.Inputs[j], got, true)
}

func TestNumericPasswordCollision(t *testing.T) {
	group := depthGroups()[22]
	input := group.Inputs[13]
	// Vary only the number, not the escaped string containing the password.
	control := strings.ReplaceAll(input, `\"n\":42`, `\"n\":43`)
	require.NotEqual(t, input, control)
	head := group.wire([]string{input, control})
	head.checkVault = true
	got := head.capture(t, wireConfig(t))
	require.Contains(t, got[0], `\"n\":42`)
	require.Contains(t, got[0], `\\\"password\\\":\\\"42\\\"`)
	require.NotContains(t, got[0], `⟦PW:#1⟧`)
	require.Contains(t, got[1], `\"n\":43`)
	require.Contains(t, got[1], `\\\"password\\\":\\\"⟦PW:#1⟧\\\"`)
}
