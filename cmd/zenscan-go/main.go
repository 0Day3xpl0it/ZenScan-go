// Command zenscan-go is the Go version of the ZenScan network and port scanner.
package main

import (
	"context"
	"os"
	"os/signal"

	"github.com/0Day3xpl0it/ZenScan-go/internal/cli"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	code := cli.Run(ctx, os.Args[1:], os.Stdout, os.Stderr)
	stop()
	os.Exit(code)
}
