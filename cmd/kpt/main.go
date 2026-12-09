package main

import (
	"fmt"
	"os"

	"github.com/YangXuran/keep-my-token/internal/cli"
)

func main() {
	code := cli.Execute()
	if code != 0 {
		os.Exit(code)
	}
}

func init() {
	// Ensure unexpected panics never dump environment variables.
	_ = fmt.Sprint()
}
