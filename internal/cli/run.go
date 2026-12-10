package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/0Day3xpl0it/ZenScan-go/internal/model"
	"github.com/0Day3xpl0it/ZenScan-go/internal/output"
	"github.com/0Day3xpl0it/ZenScan-go/internal/ports"
	"github.com/0Day3xpl0it/ZenScan-go/internal/scan"
	"github.com/0Day3xpl0it/ZenScan-go/internal/scripts"
	"github.com/0Day3xpl0it/ZenScan-go/internal/targets"
	"github.com/0Day3xpl0it/ZenScan-go/internal/text"
)

const prog = "zenscan-go"

// gate passes writes on until it is shut. After an interrupt the scan may still be
// winding down, and must not write over the final message.
type gate struct {
	mu   sync.Mutex
	to   io.Writer
	shut bool
}

func (g *gate) Write(data []byte) (int, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.shut {
		return len(data), nil
	}
	return g.to.Write(data)
}

func (g *gate) close() {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.shut = true
}

// Run executes the command and returns its exit code: 0 for success, 1 if there was
// nothing to scan or something could not be done, 2 for bad input, 130 if interrupted.
func Run(ctx context.Context, argv []string, stdout, stderr io.Writer) int {
	args, err := Parse(argv)
	switch {
	case errors.Is(err, ErrHelp):
		fmt.Fprint(stdout, Usage())
		return 0
	case errors.Is(err, ErrVersion):
		fmt.Fprintf(stdout, "ZenScan %s\n", model.Version)
		return 0
	case err != nil:
		fmt.Fprintf(stderr, "usage: %s [options] targets...\n%s: error: %v\n", prog, prog, err)
		return 2
	}

	type outcome struct {
		code int
		err  error
	}
	done := make(chan outcome, 1)
	out, log := &gate{to: stdout}, &gate{to: stderr}
	go func() {
		code, err := execute(ctx, args, argv, out, log)
		done <- outcome{code, err}
	}()
	select {
	case <-ctx.Done():
	case o := <-done:
		if ctx.Err() != nil {
			break
		}
		if o.err != nil {
			fmt.Fprintf(stderr, "%s: error: %v\n", prog, o.err)
			return 2
		}
		return o.code
	}
	out.close()
	log.close()
	fmt.Fprintf(stderr, "%s: interrupted\n", prog)
	return 130
}

// readList returns the targets in a file; blank lines and lines starting with # are skipped.
func readList(path string) ([]string, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	if !utf8.Valid(data) {
		return nil, fmt.Errorf("%s is not UTF-8 text", path)
	}
	var out []string
	lines := strings.NewReplacer("\r\n", "\n", "\r", "\n").Replace(string(data))
	for _, line := range strings.Split(lines, "\n") {
		if stripped := text.Strip(line); stripped != "" && !strings.HasPrefix(line, "#") {
			out = append(out, stripped)
		}
	}
	return out, nil
}

func value(p *string) string {
	if p == nil {
		return ""
	}
	return *p
}

// discoveryPorts reads the -PS value, which must name TCP ports only.
func discoveryPorts(spec *string) ([]int, error) {
	if spec == nil {
		return nil, nil
	}
	var found ports.List
	if text.Strip(*spec) != "" {
		var err error
		if found, err = ports.Parse(ports.Options{Spec: *spec, TCP: true}); err != nil {
			return nil, err
		}
	}
	if len(found.UDP) > 0 || len(found.TCP) == 0 {
		return nil, fmt.Errorf("-PS needs TCP ports only, got '%s'", *spec)
	}
	return found.TCP, nil
}

func execute(ctx context.Context, a Args, argv []string, stdout, stderr io.Writer) (int, error) {
	specs := append([]string{}, a.Targets...)
	if value(a.InputList) != "" {
		listed, err := readList(*a.InputList)
		if err != nil {
			return 0, err
		}
		specs = append(specs, listed...)
	}
	if len(specs) == 0 {
		fmt.Fprint(stdout, Usage())
		return 1, nil
	}

	var exclude []string
	if value(a.Exclude) != "" {
		exclude = strings.Split(*a.Exclude, ",")
	}
	list, err := targets.Collect(specs, exclude)
	if err != nil {
		return 0, err
	}
	if len(list) == 0 {
		fmt.Fprintln(stderr, "No valid targets remaining after exclusions.")
		return 1, nil
	}

	scanType := byte('T')
	for _, choice := range []struct {
		given bool
		code  byte
	}{{a.SS, 'S'}, {a.SF, 'F'}, {a.SN, 'N'}, {a.SX, 'X'}, {a.SA, 'A'}, {a.SW, 'W'}, {a.ST, 'T'}} {
		if choice.given {
			scanType = choice.code
			break
		}
	}
	anyTCP := a.ST || a.SS || a.SF || a.SN || a.SX || a.SA || a.SW
	selected, err := ports.Parse(ports.Options{
		Spec: value(a.Ports), TopPorts: a.TopPorts, Fast: a.Fast, TCP: !a.SU || anyTCP, UDP: a.SU,
	})
	if err != nil {
		return 0, err
	}
	if a.Aggressive {
		a.VersionDetect, a.OSDetect, a.SC = true, true, true
	}
	chosen, err := scripts.Resolve(value(a.Script), a.SC)
	if err != nil {
		return 0, err
	}
	knock, err := discoveryPorts(a.PS)
	if err != nil {
		return 0, err
	}

	config := scan.Config{
		ScanType: scanType, Timing: a.Timing, ServiceVersion: a.VersionDetect, OSDetect: a.OSDetect,
		Scripts: chosen, SkipDiscovery: a.Pn, PingOnly: a.Sn, DiscoveryPorts: knock,
		MaxRetries: a.MaxRetries, ScanDelay: a.ScanDelay, Sequential: a.Sequential,
		RandomizeHosts: a.RandomHosts, Verbose: a.Verbose, NoDNS: a.NoDNS, Log: stderr,
	}
	if a.MaxRate != nil {
		config.MaxRate = *a.MaxRate
	}
	if a.SourcePort != nil {
		config.SourcePort = *a.SourcePort
	}
	scanner, err := scan.New(config)
	if err != nil {
		return 0, err
	}

	started := time.Now()
	hosts, err := scanner.Run(ctx, list, selected)
	if err != nil {
		return 0, err
	}
	elapsed := time.Since(started).Seconds()
	joined := strings.Join(argv, " ")

	status := 0
	for _, h := range hosts {
		if h.Status == "error" {
			status = 1
		}
	}
	normal := output.Normal(hosts, elapsed, output.Options{
		ShowReason: a.Reason, OpenOnly: a.Open, PingOnly: a.Sn, Started: started,
	})
	fmt.Fprintln(stdout, normal)

	// Each report is written on its own so one failure cannot lose the others
	for _, report := range []struct {
		path   *string
		render func() string
	}{
		{a.ON, func() string { return normal + "\n" }},
		{a.OX, func() string { return output.XML(hosts, elapsed, joined) }},
		{a.OJ, func() string { return output.JSON(hosts, elapsed, joined) + "\n" }},
		{a.OG, func() string { return output.Greppable(hosts) + "\n" }},
	} {
		if value(report.path) == "" {
			continue
		}
		if err := output.WriteFile(*report.path, report.render()); err != nil {
			fmt.Fprintf(stderr, "%s: could not write %s: %v\n", prog, *report.path, err)
			status = 1
		}
	}
	return status, nil
}
