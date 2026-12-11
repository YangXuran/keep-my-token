//go:build unix

package session

import (
	"os"
	"os/signal"
	"syscall"

	"golang.org/x/term"
)

func (l *LiveSSH) trackTerminalResize(fd int, size ptySize) func() {
	resize := make(chan os.Signal, 1)
	signal.Notify(resize, syscall.SIGWINCH)
	stop := make(chan struct{})
	go func() {
		for {
			// Check once after login as the pane may have resized while SSH was connecting.
			width, height, err := term.GetSize(fd)
			if err == nil && width > 0 && height > 0 && (width != size.width || height != size.height) {
				_ = l.session.WindowChange(height, width)
				size = ptySize{width: width, height: height}
			}
			select {
			case <-resize:
			case <-stop:
				return
			case <-l.closeCh:
				return
			}
		}
	}()
	return func() {
		signal.Stop(resize)
		close(stop)
	}
}
