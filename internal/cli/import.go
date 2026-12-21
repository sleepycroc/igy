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
				line, name := assignment(lines.Text())
				if name == "" {
					continue
				}
				for _, f := range detect.Detect(line, detect.Options{Filename: args[0]}) {
					if f.Start <= strings.IndexByte(line, '=') {
						continue
					}
					handle, saveErr := v.GetOrCreate(cmd.Context(), vault.Entry{
						Type: token.Type(f.Type), Value: line[f.Start:f.End],
						Provider: f.Provider, Evidence: string(f.ProviderEvidence),
					})
					if saveErr != nil {
						return fmt.Errorf("import line %d: %w", n, saveErr)
					}
					if _, err = fmt.Fprintf(cmd.OutOrStdout(), "%s -> %s\n", name, handle); err != nil {
						return err
					}
				}
			}
			return lines.Err()
		}),
	}
}

var envName = regexp.MustCompile(`^[ \t]*(?:export[ \t]+)?([a-zA-Z_]\w*)[ \t]*=`)

// Keep the assignment for provider context, but never detect inside a comment.
func assignment(line string) (string, string) {
	m := envName.FindStringSubmatch(line)
	if m == nil {
		return "", ""
	}
	value := strings.TrimLeft(line[len(m[0]):], " \t")
	if value == "" {
		return "", ""
	}
	start := len(line) - len(value)
	if value[0] == '"' || value[0] == '\'' {
		if end := strings.IndexByte(value[1:], value[0]); end >= 0 {
			return line[:start+end+2], m[1]
		}
		return "", ""
	}
	content, _, _ := strings.Cut(line, "#")
	return content, m[1]
}
