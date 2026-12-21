//go:build darwin || linux

package wrap

import (
	"bufio"
	"bytes"
	"context"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/creack/pty"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
	"golang.org/x/term"

	"github.com/sleepycroc/igy/internal/config"
	"github.com/sleepycroc/igy/internal/engine"
	"github.com/sleepycroc/igy/internal/keystore"
	"github.com/sleepycroc/igy/internal/token"
	"github.com/sleepycroc/igy/internal/vault"
)

const fakeKey = "ghp_FAKEFAKEFAKEFAKEFAKEFAKEFAKEFAKEFAKE"

type witness struct {
	path  string
	codes []int
}

func (w *witness) AfterExit(_ context.Context, code int) error {
	w.codes = append(w.codes, code)
	_, err := os.Stat(w.path)
	return err
}

func runnerFixture(t *testing.T) (*Runner, *witness) {
	t.Helper()
	dir := t.TempDir()
	t.Setenv("IGY_HOME", dir)
	cfg, err := config.Load(t.Context())
	require.NoError(t, err)
	v, err := (vault.Options{}).Create(t.Context(), cfg.Paths.VaultDB, vault.Keys{
		Master: keystore.WrappingKey{1}, Recovery: keystore.WrappingKey{2},
	})
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, v.Close()) })
	e, err := engine.New(cfg, v)
	require.NoError(t, err)
	w := &witness{path: filepath.Join(dir, "record")}
	t.Setenv("FAKE_RECORD", w.path)
	return &Runner{Engine: e, Session: "test", Hook: w, Notices: new(bytes.Buffer), Output: io.Discard}, w
}

func fixture(t *testing.T) (*Runner, *witness, string) {
	t.Helper()
	r, w := runnerFixture(t)
	harness := filepath.Join(t.TempDir(), "claude")
	out, err := exec.CommandContext(t.Context(), "go", "build", "-o", harness, "./testdata/harness").CombinedOutput()
	require.NoError(t, err, string(out))
	return r, w, harness
}

func TestPTYRelaysWindowInputAndExit(t *testing.T) {
	r, w, harness := fixture(t)
	t.Setenv("FAKE_TTY", "1")
	t.Setenv("FAKE_EXIT", "37")
	master, slave, err := pty.Open()
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, master.Close()); require.NoError(t, slave.Close()) })
	setWidth := func(width uint16) {
		require.NoError(t, unix.IoctlSetWinsize(int(slave.Fd()), unix.TIOCSWINSZ, &unix.Winsize{Col: width, Row: 24}))
	}
	setWidth(79)
	read, write, err := os.Pipe()
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, read.Close()); require.NoError(t, write.Close()) })
	require.NoError(t, read.SetReadDeadline(time.Now().Add(10*time.Second)))
	original, err := term.GetState(int(slave.Fd()))
	require.NoError(t, err)
	var notices bytes.Buffer
	r.Input, r.Output, r.Notices = slave, write, &notices
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	type outcome struct {
		err  error
		code int
	}
	done := make(chan outcome, 1)
	go func() {
		code, runErr := r.Run(ctx, harness, nil)
		done <- outcome{err: runErr, code: code}
	}()
	reader := bufio.NewReader(read)
	expectLine := func(want string) {
		line, lineErr := reader.ReadString('\n')
		require.NoError(t, lineErr)
		require.Equal(t, want, strings.TrimSpace(line))
	}
	expectLine("ready 79")
	setWidth(111)
	require.NoError(t, unix.Kill(os.Getpid(), unix.SIGWINCH))
	expectLine("resize 111")
	const plain = "\x1b[A\x1b[B\x03\x01한글"
	_, err = io.WriteString(master, plain+pasteStart+fakeKey+pasteEnd+"\x1d")
	require.NoError(t, err)
	select {
	case result := <-done:
		require.NoError(t, result.err)
		require.Equal(t, 37, result.code)
	case <-ctx.Done():
		t.Fatal("harness did not exit")
	}
	data, err := os.ReadFile(w.path)
	require.NoError(t, err)
	handle := strings.TrimSuffix(strings.TrimPrefix(string(data), plain+pasteStart), pasteEnd)
	tok, err := token.Parse(handle)
	require.NoError(t, err)
	require.Equal(t, token.KEY, tok.Type())
	require.Equal(t, plain+pasteStart+handle+pasteEnd, string(data))
	require.Contains(t, notices.String(), handle)
	require.Equal(t, []int{37}, w.codes)
	// Darwin sets PENDIN when switching back to canonical mode and
	// clears it on the next input. Exercise the restored line discipline
	// (including erase processing) before comparing its steady state.
	_, err = io.WriteString(master, "ax\x7fb\n")
	require.NoError(t, err)
	var canonical [3]byte
	_, err = io.ReadFull(slave, canonical[:])
	require.NoError(t, err)
	require.Equal(t, "ab\n", string(canonical[:]))
	restored, err := term.GetState(int(slave.Fd()))
	require.NoError(t, err)
	require.Equal(t, original, restored)
}

func TestPromptAndPipeAreMaskedBeforeStart(t *testing.T) {
	r, w, claude := fixture(t)
	t.Setenv("FAKE_EXIT", "0")
	codex := filepath.Join(filepath.Dir(claude), "codex")
	require.NoError(t, os.Link(claude, codex))
	for _, test := range []struct {
		binary string
		flags  []string
	}{{claude, []string{"-p", "-c"}}, {claude, []string{"--print"}}, {codex, []string{"exec", "-c", "name='x'"}}} {
		w.codes = nil
		r.Input = strings.NewReader("stdin " + fakeKey + "\n")
		code, err := r.Run(t.Context(), test.binary, append(test.flags, fakeKey+" 를 확인해줘"))
		require.NoError(t, err)
		require.Zero(t, code)
		data, err := os.ReadFile(w.path)
		require.NoError(t, err)
		text := string(data)
		spans := token.Scan(text)
		require.Len(t, spans, 2)
		handle := text[spans[0].Start:spans[0].End]
		require.Equal(t, "stdin "+handle+"\n"+strings.Join(test.flags, "\x00")+"\x00"+handle+" 를 확인해줘", text)
		require.Equal(t, []int{0}, w.codes)
	}
}

func TestSplitDelimitersNeverReleasePartialPaste(t *testing.T) {
	r, _ := runnerFixture(t)
	var data bytes.Buffer
	stream := inputStream{runner: r, dest: &data}
	stream.requested.Store(true)
	for _, b := range []byte(pasteStart + fakeKey + pasteEnd[:5]) {
		require.NoError(t, stream.write(t.Context(), []byte{b}))
	}
	require.Equal(t, pasteStart, data.String())
	require.NoError(t, stream.write(t.Context(), []byte("~")))
	handle := strings.TrimSuffix(strings.TrimPrefix(data.String(), pasteStart), pasteEnd)
	_, err := token.Parse(handle)
	require.NoError(t, err)
}

func TestSplitModeRequestsKeepPastePairsBalanced(t *testing.T) {
	r, _ := runnerFixture(t)
	var child, screen bytes.Buffer
	stream := inputStream{runner: r, dest: &child}
	filter := pasteFilter{requested: &stream.requested, ownsTerminal: true}
	output := func(text string) {
		for _, b := range []byte(text) {
			visible, err := filter.filter([]byte{b})
			require.NoError(t, err)
			_, err = screen.Write(visible)
			require.NoError(t, err)
		}
	}
	input := func(text string) {
		for _, b := range []byte(text) {
			require.NoError(t, stream.write(t.Context(), []byte{b}))
		}
	}
	output("\x1b[?2003h" + outerOn + "a")
	input(pasteStart + "first")
	output(outerOff)
	input(pasteEnd + pasteStart + "second")
	output(outerOn + "\x1b[?2004X")
	input(pasteEnd + "\x1b[A")
	require.Equal(t, pasteStart+"first"+pasteEnd+"second\x1b[A", child.String())
	require.Equal(t, "\x1b[?2003ha\x1b[?2004X", screen.String())
}
