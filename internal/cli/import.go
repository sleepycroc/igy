package cli

import (
	"bufio"
	"errors"
	"fmt"
	"os"
	"regexp"
	"strings"

	"github.com/spf13/cobra"

	"github.com/sleepycroc/igy/internal/detect"
	"github.com/sleepycroc/igy/internal/token"
	"github.com/sleepycroc/igy/internal/vault"
)

func newImportCommand() *cobra.Command {
	return &cobra.Command{
		Use: "import <file.env>", Short: "Register detected values without changing the file",
		Args: cobra.ExactArgs(1),
		RunE: unlocked(func(cmd *cobra.Command, v *vault.Vault, args []string) (err error) {
			file, err := os.Open(args[0])
			if err != nil {
				return err
			}
			defer func() { err = errors.Join(err, file.Close()) }()
			lines := bufio.NewScanner(file)
			for n := 1; lines.Scan(); n++ {
				name, entry, parseErr := assignment(lines.Text(), args[0])
				if parseErr != nil {
					return fmt.Errorf("import line %d: %w", n, parseErr)
				}
				if entry.Type == "" {
					continue
				}
				handle, saveErr := v.GetOrCreate(cmd.Context(), entry)
				if saveErr != nil {
					return fmt.Errorf("import line %d: %w", n, saveErr)
				}
				if _, err = fmt.Fprintf(cmd.OutOrStdout(), "%s -> %s\n", name, handle); err != nil {
					return err
				}
			}
			return lines.Err()
		}),
	}
}

var (
	envName      = regexp.MustCompile(`^[ \t]*(?:export[ \t]+)?([a-zA-Z_]\w*)[ \t]*=[ \t]*`)
	passwordName = regexp.MustCompile(`(?i)(^|_)(password|passwd|pwd|pw)(_|$)`)
	errQuoting   = errors.New("invalid dotenv quoting or escape")
)

// Findings classify an assignment; only the dotenv parser determines its bytes.
func assignment(line, filename string) (string, vault.Entry, error) {
	m := envName.FindStringSubmatch(line)
	if m == nil {
		return "", vault.Entry{}, nil
	}
	value, literal, err := dotenvValue(line[len(m[0]):])
	if err != nil || value == "" {
		return "", vault.Entry{}, err
	}
	text := m[1] + "=" + literal
	for _, f := range detect.Detect(text, detect.Options{Filename: filename}) {
		if f.Start <= len(m[1]) {
			continue
		}
		if passwordName.MatchString(m[1]) || text[f.Start:f.End] != value {
			return m[1], vault.Entry{Type: token.PW, Value: value}, nil
		}
		return m[1], vault.Entry{
			Type: token.Type(f.Type), Value: value, Provider: f.Provider, Evidence: string(f.ProviderEvidence),
		}, nil
	}
	return "", vault.Entry{}, nil
}

// Return both the decoded value and its spelling without any trailing comment.
// Detection needs the original quotes and escapes to distinguish literal dollars.
func dotenvValue(raw string) (string, string, error) {
	var quote byte
	i := 0
	if strings.HasPrefix(raw, `"`) || strings.HasPrefix(raw, `'`) {
		quote, i = raw[0], 1
	}
	value := make([]byte, 0, len(raw))
	for ; i < len(raw); i++ {
		c := raw[i]
		switch {
		case quote != 0 && c == quote:
			tail := strings.TrimLeft(raw[i+1:], " \t")
			if tail != "" && tail[0] != '#' {
				return "", "", errQuoting
			}
			return string(value), raw[:i+1], nil
		case quote == 0 && c == '#':
			return strings.TrimRight(string(value), " \t"), strings.TrimRight(raw[:i], " \t"), nil
		case c == '\\':
			if i+1 == len(raw) {
				return "", "", errQuoting
			}
			if decoded, ok := dotenvEscape(raw[i+1], quote); ok {
				c = decoded
				i++
			}
		}
		value = append(value, c)
	}
	if quote != 0 {
		return "", "", errQuoting
	}
	return strings.TrimRight(string(value), " \t"), strings.TrimRight(raw, " \t"), nil
}

func dotenvEscape(c, quote byte) (byte, bool) {
	if c == quote || c == '\\' {
		return c, true
	}
	if quote == '"' {
		switch c {
		case 'n':
			return '\n', true
		case 'r':
			return '\r', true
		case 't':
			return '\t', true
		}
	}
	return c, quote != '\'' && (c == '$' || c == '#' || c == '"' || c == '\'')
}
