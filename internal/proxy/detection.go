package proxy

import (
	"context"

	"github.com/sleepycroc/igy/internal/engine"
	"github.com/sleepycroc/igy/internal/vault"
)

// maskText is the proxy's only way into the engine's masking, so the only
// way text reaches a detector for new values: those detectors never see the
// number tokens of any JSON layer in text (numberSpans), nor the carried
// spans of number tokens text kept from the text it was spliced from.
func (x *exchange) maskText(ctx context.Context, session engine.Session, text string, carried []vault.Span,
	result bool,
) (engine.Result, error) {
	numbers := mergeSpans(append(numberSpans(text, result), carried...))
	return x.engine.MaskOutside(ctx, session, engine.ModelBound, text, numbers)
}
