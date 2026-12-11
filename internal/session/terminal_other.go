//go:build !unix

package session

func (l *LiveSSH) trackTerminalResize(_ int, _ ptySize) func() {
	return func() {}
}
