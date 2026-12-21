//go:build !golden

package proxy_test

// fullCorpus is false in the default run, which keeps a deterministic sample
// of every recorded and generated corpus; make check-golden runs all of them.
const fullCorpus = false
