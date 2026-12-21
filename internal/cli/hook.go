package cli

import (
	"errors"
	"io"

	"github.com/spf13/cobra"

	"github.com/sleepycroc/igy/internal/adapter"
	"github.com/sleepycroc/igy/internal/config"
	"github.com/sleepycroc/igy/internal/engine"
	"github.com/sleepycroc/igy/internal/vault"
)

const hookFailure = "[igy] blocked: hook failed. Check the payload, configuration and vault access before retrying"

func newHookCommand(registry adapter.Registry) *cobra.Command {
	return &cobra.Command{
		Use: "hook <harness> <event>", Short: "Handle one assistant event from stdin",
		Args: cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) (err error) {
			h, err := registry.Lookup(args[0])
			if err != nil {
				return err
			}
			profile := h.Profile()
			event, ok := profile.Events[args[1]]
			if !ok {
				return errors.New("unsupported hook event or harness not connected")
			}
			r := adapter.Runtime{Profile: profile, Lock: lockSetup}
			delivered := false
			defer func() {
				if finishErr := r.Finish(delivered); finishErr != nil {
					err = errors.Join(err, errors.New("cannot finalize hook notices"))
				}
			}()
			wire, handleErr := handleHook(cmd, &r, event)
			valid := handleErr == nil && len(wire) != 0
			if !valid {
				// Command errors fail open on some clients. Return a valid
				// denial with exit 0 instead, without echoing any diagnostics.
				if event.Block == nil {
					return errors.New(hookFailure)
				}
				wire = event.Block(hookFailure)
			}
			n, writeErr := cmd.OutOrStdout().Write(wire)
			if writeErr != nil || n != len(wire) {
				return errors.New("cannot deliver hook response")
			}
			delivered = valid
			return nil
		},
	}
}

func handleHook(cmd *cobra.Command, r *adapter.Runtime, event adapter.Event) ([]byte, error) {
	const limit = 32 << 20
	data, err := io.ReadAll(io.LimitReader(cmd.InOrStdin(), limit+1))
	if err != nil || len(data) > limit || event.Parse == nil {
		return nil, errors.New("invalid hook input")
	}
	req, err := event.Parse(data)
	if err != nil {
		return nil, err
	}
	var wire []byte
	err = withVault(cmd, func(cfg config.Config, v *vault.Vault) error {
		e, buildErr := engine.New(cfg, v)
		if buildErr != nil {
			return buildErr
		}
		r.Engine, r.Home = e, cfg.Paths.Home
		var runErr error
		wire, runErr = r.Handle(cmd.Context(), event, req)
		return runErr
	})
	return wire, err
}
