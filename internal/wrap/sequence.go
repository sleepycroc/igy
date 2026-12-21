package wrap

import (
	"io"
	"strings"
)

// Only a possible bracketed-paste opener needs buffering. Other terminal
// reports stream straight to the child until completion or an idle gap.
type inputSequence uint8

// A continuous, unterminated control string must not keep the input
// outside burst detection forever. The introducer is not payload.
const maxStringPayload = 4096

const (
	ordinary      inputSequence = iota
	parameters                  // CSI, through the final byte
	controlString               // OSC, DCS, SOS, PM or APC
	ss3                         // ESC O introduces exactly one key byte
	mouseButton                 // X10: three opaque bytes after CSI M
	mouseColumn
	mouseRow
)

func (s *inputStream) releaseShortcut() error {
	// Report bytes have already been forwarded. Replaying them would
	// duplicate the keystroke; retaining the state would bypass masking.
	s.sequence = ordinary
	if s.sent == s.prefix {
		return nil
	}
	_, err := io.WriteString(s.dest, pasteStart[s.sent:s.prefix])
	if err == nil {
		s.sent = s.prefix
	}
	return err
}

func (s *inputStream) escapeByte(b byte) error {
	if s.prefix != 0 && b == pasteStart[s.prefix] {
		s.prefix++
		if s.prefix == len(pasteStart) {
			return s.openPaste()
		}
		return nil
	}

	prefix := s.prefix
	s.prefix = 0
	if prefix != 0 {
		if _, err := io.WriteString(s.dest, pasteStart[:prefix]); err != nil {
			return err
		}
	}
	// A new ESC cancels an unfinished sequence. This also handles ST
	// (ESC backslash) and lets a real paste opener take priority.
	if b == pasteStart[0] && s.sequence < mouseButton {
		s.sequence, s.prefix = ordinary, 1
		return nil
	}
	if prefix == 0 {
		s.sequence = s.nextSequence(b)
	} else {
		s.stringBytes = 0
		s.sequence = afterPrefix(prefix, b)
	}
	_, err := s.dest.Write([]byte{b})
	return err
}

func (s *inputStream) openPaste() error {
	sent := s.sent
	s.phase, s.prefix, s.sent = collecting, 0, 0
	s.closer = ""
	if !s.requested.Load() {
		return nil
	}
	s.closer = pasteEnd
	_, err := io.WriteString(s.dest, pasteStart[sent:])
	return err
}

// A completed burst may contain the tail of a split terminal report.
// This is an additional scan boundary only; it never changes parser state
// or permits any bytes to bypass masking.
func reportBoundary(released int, text string) int {
	switch {
	case released == 0 || len(text) < 2:
		return 0
	case released == 1:
		if text[0] == '\\' { // ST
			return 1
		}
	case released == 2 && text[0] == 'M':
		if len(text) > 4 { // X10 button and coordinates
			return 4
		}
	case released == 2 && text[0] >= 0x40:
		if strings.ContainsRune("ABCDEFHIOPQRSZ", rune(text[0])) {
			return 1 // unparameterized cursor, function or focus key
		}
	default:
		for i := range len(text) - 1 {
			if text[i] >= 0x40 && text[i] <= 0x7e {
				return i + 1
			}
		}
	}
	return 0
}

func afterPrefix(prefix int, b byte) inputSequence {
	if prefix == 2 && b == 'M' {
		return mouseButton
	}
	if prefix >= 2 {
		return parameterState(b)
	}
	switch b {
	case ']', 'P', 'X', '^', '_':
		return controlString
	case 'O':
		return ss3
	default:
		return ordinary // Alt+key, including the end of ST
	}
}

func (s *inputStream) nextSequence(b byte) inputSequence {
	switch s.sequence {
	case mouseButton:
		return mouseColumn
	case mouseColumn:
		return mouseRow
	case mouseRow, ss3:
		return ordinary
	case controlString:
		s.stringBytes++
		if s.stringBytes >= maxStringPayload || b == '\a' || b == 0x18 || b == 0x1a {
			return ordinary
		}
		return controlString
	case ordinary:
		return ordinary
	case parameters:
		return parameterState(b)
	}
	return ordinary
}

func parameterState(b byte) inputSequence {
	if b == 0x18 || b == 0x1a || (b >= 0x40 && b <= 0x7e) {
		return ordinary
	}
	return parameters
}
