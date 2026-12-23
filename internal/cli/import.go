package cli

import (
	"bufio"
	"context"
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
		RunE: unlocked(runImport),
	}
}

func runImport(cmd *cobra.Command, v *vault.Vault, args []string) (err error) {
	file, err := os.Open(args[0])
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, file.Close()) }()
	staged := v.Staged()
	batch := importBatch{base: v, firstLine: make(map[string]int)}
	var refused []error
	lines := bufio.NewScanner(file)
	const maxLine = 1 << 20
	lines.Buffer(nil, maxLine)
	n := 1
	for ; lines.Scan(); n++ {
		a, parseErr := assignment(lines.Text())
		if parseErr != nil {
			refused = append(refused, fmt.Errorf("import line %d: %w", n, parseErr))
			continue
		}
		if a.value == "" {
			continue
		}
		if detect.IsPlaceholderOrReference(a.value, a.literal) {
			fmt.Fprintf(&batch.output, "%s: skipped (placeholder)\n", a.name)
			continue
		}
		entry := a.classify(detect.Options{Filename: args[0]})
		if entry.Type == "" {
			continue
		}
		handle, saveErr := register(cmd.Context(), staged, entry)
		if saveErr != nil {
			saveErr = batch.conflict(cmd.Context(), handle, saveErr)
			refused = append(refused, fmt.Errorf("import line %d: %w", n, saveErr))
			continue
		}
		batch.record(n, a.name, handle)
	}
	if err = lines.Err(); err != nil {
		refused = append(refused, fmt.Errorf("[igy] import line %d (1 MiB buffer): %w", n, err))
	}
	if len(refused) != 0 {
		return fmt.Errorf("[igy] nothing imported: %w", errors.Join(refused...))
	}
	if err = staged.Commit(cmd.Context()); err != nil {
		return err
	}
	_, err = fmt.Fprint(cmd.OutOrStdout(), batch.output.String())
	return err
}

type importBatch struct {
	base      *vault.Vault
	firstLine map[string]int
	output    strings.Builder
}

// Name the earlier line rather than a provisional token that won't exist.
func (b *importBatch) conflict(ctx context.Context, handle string, err error) error {
	first := b.firstLine[handle]
	if first == 0 || !errors.Is(err, errAlternate) {
		return err
	}
	original, lookupErr := b.base.Resolve(ctx, handle)
	if lookupErr != nil {
		return lookupErr
	}
	if original.Status == vault.Unknown {
		return fmt.Errorf("[igy] conflicts with line %d: %w", first, errAlternate)
	}
	return err
}

func (b *importBatch) record(line int, name, handle string) {
	if b.firstLine[handle] == 0 {
		b.firstLine[handle] = line
	}
	fmt.Fprintf(&b.output, "%s -> %s\n", name, handle)
}

var (
	envName      = regexp.MustCompile(`^[ \t]*(?:export[ \t]+)?([a-zA-Z_]\w*)[ \t]*=[ \t]*`)
	passwordName = regexp.MustCompile(`(?i)(^|_)(password|passwd|pwd|pw)(_|$)`)
	errQuoting   = errors.New("invalid dotenv quoting or escape")
)

type envAssignment struct {
	name, value, literal string
}

func assignment(line string) (envAssignment, error) {
	m := envName.FindStringSubmatch(line)
	if m == nil {
		return envAssignment{}, nil
	}
	value, literal, err := dotenvValue(line[len(m[0]):])
	return envAssignment{name: m[1], value: value, literal: literal}, err
}

// Findings classify an assignment; only the dotenv parser determines its bytes.
func (a envAssignment) classify(opts detect.Options) vault.Entry {
	trimmed := strings.TrimSpace(a.value)
	// Escaped padding (e.g. \t) can hide a key boundary in the source.
	// Check the decoded candidate first but retain the original for literals.
	spellings := []string{a.literal}
	if trimmed != a.value && strings.Contains(a.literal, `\`) {
		spellings = []string{trimmed, a.literal}
	}
	for _, spelling := range spellings {
		text := a.name + "=" + spelling
		for _, f := range detect.Detect(text, opts) {
			if f.Start <= len(a.name) {
				continue
			}
			match := text[f.Start:f.End]
			if f.Type == detect.Key && match == trimmed {
				return detectedEntry(f, a.value)
			}
			if spelling != a.literal {
				continue
			}
			if passwordName.MatchString(a.name) || match != a.value {
				return vault.Entry{Type: token.PW, Value: a.value}
			}
			return detectedEntry(f, a.value)
		}
	}
	return vault.Entry{}
}

func detectedEntry(f detect.Finding, value string) vault.Entry {
	return vault.Entry{
		Type: token.Type(f.Type), Value: value, Provider: f.Provider, Evidence: string(f.ProviderEvidence),
	}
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
