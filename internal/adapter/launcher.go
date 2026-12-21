package adapter

import "strings"

// LaunchScript starts the first other copy of a built-in harness on PATH.
// Only pass constant executable names, never input from the environment.
func LaunchScript(name string) []byte {
	const script = `#!/bin/sh
# Installed by igy setup; removed by igy setup --remove.
self=$(cd "$(dirname "$0")" && pwd -P)
set -f
IFS=:
for dir in $PATH; do
  if [ -n "$dir" ] && [ -x "$dir/@name@" ] && [ "$(cd "$dir" 2>/dev/null && pwd -P)" != "$self" ]; then
    unset IFS
    exec igy run "$dir/@name@" "$@"
  fi
done
echo "igy: no @name@ executable found on PATH" >&2
exit 127
`
	return []byte(strings.ReplaceAll(script, "@name@", name))
}
