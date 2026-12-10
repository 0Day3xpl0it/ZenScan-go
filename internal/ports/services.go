package ports

import (
	"bufio"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
)

type key struct {
	port  int
	proto string
}

var curated = func() map[key]string {
	m := map[key]string{}
	for _, e := range topTCP {
		m[key{e.port, "tcp"}] = e.name
	}
	for _, e := range topUDP {
		m[key{e.port, "udp"}] = e.name
	}
	return m
}()

// system holds the operating system's services file, which Python reaches through getservbyport.
var system = sync.OnceValue(func() map[key]string {
	path := "/etc/services"
	if runtime.GOOS == "windows" {
		path = filepath.Join(os.Getenv("SystemRoot"), "System32", "drivers", "etc", "services")
	}
	file, err := os.Open(path)
	if err != nil {
		return nil
	}
	defer file.Close()
	return parseServices(file)
})

// parseServices reads "name port/proto aliases # comment" lines. The first name wins.
func parseServices(r io.Reader) map[key]string {
	m := map[key]string{}
	lines := bufio.NewScanner(r)
	for lines.Scan() {
		line, _, _ := strings.Cut(lines.Text(), "#")
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		number, proto, found := strings.Cut(fields[1], "/")
		port, err := strconv.Atoi(number)
		if !found || err != nil {
			continue
		}
		if _, seen := m[key{port, proto}]; !seen {
			m[key{port, proto}] = fields[0]
		}
	}
	return m
}

// Service names the service usually found on a port; proto is "tcp" or "udp".
func Service(port int, proto string) string {
	if name, ok := curated[key{port, proto}]; ok {
		return name
	}
	if name, ok := system()[key{port, proto}]; ok {
		return name
	}
	return "unknown"
}
