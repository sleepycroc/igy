// The fake harness reports terminal events on stdout and records input on disk.
package main

import (
	"bytes"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"

	"golang.org/x/term"
)

func main() {
	code, err := run()
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(100)
	}
	os.Exit(code)
}

func run() (int, error) {
	code, err := strconv.Atoi(os.Getenv("FAKE_EXIT"))
	if err != nil {
		return 0, err
	}
	var data []byte
	if os.Getenv("FAKE_TTY") == "" {
		data, err = io.ReadAll(os.Stdin)
		data = append(data, strings.Join(os.Args[1:], "\x00")...)
	} else {
		data, err = interactive()
	}
	if err != nil {
		return 0, err
	}
	return code, os.WriteFile(os.Getenv("FAKE_RECORD"), data, 0o600)
}

func interactive() ([]byte, error) {
	fd := int(os.Stdin.Fd())
	if _, err := term.MakeRaw(fd); err != nil {
		return nil, err
	}
	win := make(chan os.Signal, 1)
	signal.Notify(win, syscall.SIGWINCH)
	defer signal.Stop(win)
	report := func(event string) error {
		cols, _, err := term.GetSize(fd)
		if err != nil {
			return err
		}
		_, err = fmt.Printf("%s %d\n", event, cols)
		return err
	}
	if _, err := fmt.Print("\x1b[?2004h"); err != nil {
		return nil, err
	}
	if err := report("ready"); err != nil {
		return nil, err
	}
	<-win
	if err := report("resize"); err != nil {
		return nil, err
	}
	var data bytes.Buffer
	var b [1]byte
	for {
		if _, err := io.ReadFull(os.Stdin, b[:]); err != nil {
			return nil, err
		}
		if b[0] == 0x1d {
			return data.Bytes(), nil
		}
		data.WriteByte(b[0])
	}
}
