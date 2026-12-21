package cli

import (
	"context"
	"errors"
	"net"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/spf13/cobra"

	"github.com/sleepycroc/igy/internal/config"
	"github.com/sleepycroc/igy/internal/engine"
	"github.com/sleepycroc/igy/internal/keystore"
	"github.com/sleepycroc/igy/internal/proxy"
	"github.com/sleepycroc/igy/internal/vault"
)

func newProxyCommand() *cobra.Command {
	var mode string
	cmd := &cobra.Command{
		Use:   "proxy",
		Short: "Mask model requests on the configured loopback address",
		Args:  cobra.NoArgs,
		RunE: func(c *cobra.Command, _ []string) error {
			ctx, stop := signal.NotifyContext(c.Context(), os.Interrupt, syscall.SIGTERM)
			defer stop()
			return runProxy(ctx, proxy.Mode(mode))
		},
	}
	cmd.Flags().StringVar(&mode, "mode", string(proxy.Restore), "restore tool calls or use mask-only with a hook")
	return cmd
}

func runProxy(ctx context.Context, mode proxy.Mode) (err error) {
	cfg, err := config.Load(ctx)
	if err != nil {
		return err
	}
	h, err := vault.ReadHeader(ctx, cfg.Paths.VaultDB)
	if err != nil {
		return err
	}
	r := keystore.Resolver{LookupEnv: os.LookupEnv}
	if h.Params == nil {
		r.Keyring = keystore.OSKeyring{Service: "igy:" + h.ID}
	}
	key, err := r.Resolve(ctx, h.Params)
	if err != nil {
		return err
	}
	v, err := (vault.Options{}).Open(ctx, cfg.Paths.VaultDB, key)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, v.Close()) }()
	e, err := engine.New(cfg, v)
	if err != nil {
		return err
	}
	handler, err := proxy.New(cfg.Proxy, e, mode)
	if err != nil {
		return err
	}
	srv := &http.Server{
		Addr: cfg.Proxy.Listen.String(), Handler: handler,
		ReadHeaderTimeout: 10 * time.Second, ReadTimeout: 2 * time.Minute,
		WriteTimeout: 32 * time.Minute, IdleTimeout: time.Minute,
		BaseContext: func(net.Listener) context.Context { return ctx },
	}
	done := make(chan error, 1)
	go func() { done <- srv.ListenAndServe() }()
	select {
	case err = <-done:
		return err
	case <-ctx.Done():
		shutdown, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
		defer cancel()
		err = srv.Shutdown(shutdown)
		if serveErr := <-done; !errors.Is(serveErr, http.ErrServerClosed) {
			return errors.Join(err, serveErr)
		}
		return err
	}
}
