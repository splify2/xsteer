//go:build !windows

package main

import (
	"fmt"
	"os"
)

func main() {
	fmt.Fprintln(os.Stderr, "xsteer-gui существует только для Windows")
	os.Exit(1)
}
