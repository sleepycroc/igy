// Command igy runs the igy CLI.
package main

import (
	"os"

	"github.com/sleepycroc/igy/internal/cli"
)

func main() {
	if err := cli.NewRootCommand().Execute(); err != nil {
		os.Exit(1)
	}
}
