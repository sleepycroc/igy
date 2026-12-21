// The fake harness reports terminal events on stdout and records input on disk.
package main

/*
#include <termios.h>
#include <sys/ioctl.h>
#include <unistd.h>
static int raw(void) {
	struct termios t;
	if (tcgetattr(0, &t)) return -1;
	cfmakeraw(&t);
	return tcsetattr(0, TCSANOW, &t);
}
static int cols(void) {
	struct winsize w;
	return ioctl(0, TIOCGWINSZ, &w) == 0 ? w.ws_col : -1;
}
*/
import "C"

import (
	"bytes"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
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
	if C.raw() != 0 {
		return nil, syscall.ENOTTY
	}
	win := make(chan os.Signal, 1)
	signal.Notify(win, syscall.SIGWINCH)
	defer signal.Stop(win)
	fmt.Printf("ready %d\n", int(C.cols()))
	<-win
	fmt.Printf("resize %d\n", int(C.cols()))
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
