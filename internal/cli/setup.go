package cli

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/spf13/cobra"

	"github.com/sleepycroc/igy/internal/adapter"
	"github.com/sleepycroc/igy/internal/config"
)

func newSetupCommand(registry adapter.Registry) *cobra.Command {
	var name string
	var dryRun, remove bool
	cmd := &cobra.Command{
		Use: "setup", Short: "Install or remove assistant integrations",
		Args: cobra.ExactArgs(0),
		RunE: func(cmd *cobra.Command, _ []string) error {
			selected := registry
			if name != "" {
				h, err := registry.Lookup(name)
				if err != nil {
					return err
				}
				selected = adapter.Registry{h}
			}
			op := installation{selected: selected, dryRun: dryRun, remove: remove, explicit: name != ""}
			return op.run(cmd)
		},
	}
	cmd.Flags().StringVar(&name, "harness", "", "Select one harness instead of auto-detection")
	cmd.Flags().BoolVar(&dryRun, "dry-run", false, "Preview without changing harness files")
	cmd.Flags().BoolVar(&remove, "remove", false, "Restore previous configuration")
	return cmd
}

type installation struct {
	selected                 adapter.Registry
	dryRun, remove, explicit bool
}

func (op installation) run(cmd *cobra.Command) (err error) {
	cfg, err := config.Load(cmd.Context())
	if err != nil {
		return err
	}
	if !op.dryRun {
		lock, openErr := os.OpenFile(filepath.Join(cfg.Paths.Home, "setup.lock"), os.O_CREATE|os.O_RDWR, 0o600)
		if openErr != nil {
			return openErr
		}
		defer func() { err = errors.Join(err, lock.Close()) }()
		if err = lockSetup(lock); err != nil {
			return fmt.Errorf("lock setup: %w", err)
		}
	}
	for _, h := range op.selected {
		if !op.explicit && !op.remove && !h.Installed() {
			continue
		}
		if err = op.apply(cmd, cfg, h); err != nil {
			return err
		}
	}
	return nil
}

func (op installation) apply(cmd *cobra.Command, cfg config.Config, h adapter.Harness) error {
	p := h.Profile()
	route, err := adapter.Routing(cfg, p)
	if err != nil {
		return err
	}
	setup := adapter.Setup{Harness: h, Home: cfg.Paths.Home, Route: route}
	action := "install; " + route.BaseURL + "; run " + route.Command
	if op.remove {
		action = "remove"
	}
	if op.dryRun {
		action = "dry run: " + action
	}
	err = setup.Apply(cmd.Context(), op.remove, op.dryRun)
	if errors.Is(err, adapter.ErrDisconnected) && (!op.explicit || op.dryRun) {
		action = "not connected; no changes"
	} else if err != nil {
		return fmt.Errorf("%s setup: %w", p.Name, err)
	}
	if err == nil && !op.remove {
		hint, hintErr := launcherHint(h)
		problems, problemErr := hookProblems(h)
		if err = errors.Join(hintErr, problemErr); err != nil {
			return err
		}
		action += hint
		if problems != "" {
			action += "; warning: " + problems
		}
	}
	_, err = fmt.Fprintf(cmd.OutOrStdout(), "%s: %s\n", p.Name, action)
	return err
}

func hookProblems(h adapter.Harness) (string, error) {
	d, ok := h.(adapter.Diagnoser)
	if !ok {
		return "", nil
	}
	problems, err := d.Problems()
	return strings.Join(problems, ", "), err
}

func newStatusCommand(registry adapter.Registry) *cobra.Command {
	return &cobra.Command{
		Use: "status", Short: "Show assistant configuration and protection limits",
		Args: cobra.ExactArgs(0),
		RunE: func(cmd *cobra.Command, _ []string) error {
			cfg, err := config.Load(cmd.Context())
			if err != nil {
				return err
			}
			var failures []error
			for _, h := range registry {
				if statusErr := report(cmd, cfg, h); statusErr != nil {
					failures = append(failures, statusErr)
				}
			}
			return errors.Join(failures...)
		},
	}
}

func report(cmd *cobra.Command, cfg config.Config, h adapter.Harness) error {
	p := h.Profile()
	route, err := adapter.Routing(cfg, p)
	if err != nil {
		return err
	}
	setup := adapter.Setup{Harness: h, Home: cfg.Paths.Home, Route: route}
	connected, err := setup.Connected()
	wrapper, wrapperErr := wrapperState(h)
	problems, problemErr := hookProblems(h)
	err = errors.Join(err, wrapperErr, problemErr)
	installed := h.Installed()
	status := "not connected; tier=none; restore=none; planned "
	switch {
	case problems != "":
		status = "hooks not running (" + problems + "); tier=none; restore=none; planned "
	case installed && connected:
		status = "connected (configuration only); "
	}
	_, writeErr := fmt.Fprintf(cmd.OutOrStdout(), "%s: installed=%t; %stier=%s; restore=%s; %s%s; %s\n",
		p.Name, installed, status, p.TierReport(), p.Restore, route.Command, wrapper, p.Limitations)
	return errors.Join(err, writeErr)
}
