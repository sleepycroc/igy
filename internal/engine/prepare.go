package engine

import (
	"context"
	"errors"

	"github.com/sleepycroc/igy/internal/detect"
	"github.com/sleepycroc/igy/internal/vault"
)

// Discover visits one field without losing its carrier role.
type Discover func(string, detect.TextField) error

// Prepare visits the entire unit for original registrations before adding
// context. The visitor must be replayable; files can stream each pass
// without retaining the transcript. The returned renderer knows which
// contextual values were first registered by this selection alone.
func (e *Engine) Prepare(ctx context.Context, visit func(Discover) error) (*Engine, error) {
	discover := func(scan *Engine) error {
		protocol := scan.Originals(nil).Fragments()
		return visit(func(text string, field detect.TextField) error {
			owner := scan
			if !field.AllowsReplay() && field != detect.Arguments {
				owner = protocol
			}
			_, err := owner.MaskOutside(ctx, "", ModelBound, text, nil)
			return err
		})
	}
	for range 3 {
		v := e.v.Staged()
		scan := e.With(v)
		scope := detect.NewContextScope()
		scan.contextual = scope.Values
		pending := false
		err := discover(scan.Originals(func() { pending = true }))
		if err == nil && pending {
			// A later candidate may collide with an earlier field.
			err = visit(func(text string, _ detect.TextField) error {
				scope.Check(text)
				return nil
			})
		}
		if err == nil && pending {
			err = discover(scan)
		}
		if err != nil {
			return nil, err
		}
		if err = v.Commit(ctx); errors.Is(err, vault.ErrConflict) {
			continue
		}
		if err != nil {
			return nil, err
		}
		render := e.Originals(nil)
		render.fresh = scan.fresh
		return render, nil
	}
	return nil, vault.ErrConflict
}
