// Command zenscan-go is the Go version of the ZenScan network and port scanner.
package main

import (
	"fmt"
	"io"
	"os"
)

// version tracks the Python ZenScan release this port matches.
const version = "1.1.0"

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

// run executes the command and returns its exit code.
func run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 1 && (args[0] == "-V" || args[0] == "--version") {
		fmt.Fprintf(stdout, "ZenScan %s\n", version)
		return 0
	}
	fmt.Fprintln(stderr, "zenscan-go: error: scanning is not ported yet; only --version works")
	return 2
}
