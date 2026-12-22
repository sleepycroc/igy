//go:build !golden

package proxy

// fullSpy is false in the default run, which replays a deterministic sample
// of the generated corpus through the detector spy; make check-golden
// replays all of it.
const fullSpy = false
