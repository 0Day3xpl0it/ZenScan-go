// Command zenscan-go is the Go version of the ZenScan network and port scanner.
package main

import (
	"context"
	"os"
	"os/signal"
	"runtime/debug"

	"github.com/0Day3xpl0it/ZenScan-go/internal/cli"
)

func main() {
	// A scan holds little that lives long, so collecting often keeps the memory small and
	// costs almost no time
	if os.Getenv("GOGC") == "" {
		debug.SetGCPercent(25)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	code := cli.Run(ctx, os.Args[1:], os.Stdout, os.Stderr)
	stop()
	os.Exit(code)
}
