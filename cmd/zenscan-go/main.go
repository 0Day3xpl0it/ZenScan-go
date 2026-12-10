// Command zenscan-go is the Go version of the ZenScan network and port scanner.
package main

import (
	"fmt"
	"io"
	"os"

	"github.com/0Day3xpl0it/ZenScan-go/internal/model"
)

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

// run executes the command and returns its exit code.
func run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 1 && (args[0] == "-V" || args[0] == "--version") {
		fmt.Fprintf(stdout, "ZenScan %s\n", model.Version)
		return 0
	}
	fmt.Fprintln(stderr, "zenscan-go: error: scanning is not ported yet; only --version works")
	return 2
}
