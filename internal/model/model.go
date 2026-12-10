package model

import (
	"strings"
	"time"
)

// Version is the Python ZenScan release this port matches.
const Version = "1.1.0"

// Port is the result for one port.
type Port struct {
	Port      int
	Proto     string // tcp or udp
	State     string // open, closed, filtered, unfiltered or open|filtered
	Reason    string
	Service   string
	Product   string
	Version   string
	ExtraInfo string
	Banner    string
	TLS       bool
	RTTms     *float64
	TTL       *int
	Window    *int
	Scripts   []Script // in the order they ran
}

// Script is the output of one script on a port.
type Script struct {
	Name, Output string
}

// VersionString joins product, version and extra information for the text reports.
func (p Port) VersionString() string {
	var parts []string
	for _, part := range []string{p.Product, p.Version} {
		if part != "" {
			parts = append(parts, part)
		}
	}
	s := strings.Join(parts, " ")
	switch {
	case p.ExtraInfo == "":
		return s
	case s == "":
		return "(" + p.ExtraInfo + ")"
	}
	return s + " (" + p.ExtraInfo + ")"
}

// OSGuess is one operating system guess.
type OSGuess struct {
	Name     string
	Accuracy int
	Evidence string
}

// Host is the result for one target.
type Host struct {
	Target       string
	IP           string
	Hostname     string
	Status       string // up, down or error
	StatusReason string
	LatencyMs    *float64
	Ports        []Port
	OSGuesses    []OSGuess
	Start, End   time.Time
}

// NewHost returns a host that is up until discovery says otherwise.
func NewHost(target, ip string) Host {
	return Host{Target: target, IP: ip, Status: "up", StatusReason: "user-set", Start: time.Now()}
}
