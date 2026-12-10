package output

import (
	"fmt"
	"strconv"
	"strings"

	"github.com/0Day3xpl0it/ZenScan-go/internal/model"
	"github.com/0Day3xpl0it/ZenScan-go/internal/text"
)

type element struct {
	name     string
	attrs    [][2]string
	children []*element
}

func (e *element) add(name string, attrs ...[2]string) *element {
	child := &element{name: name, attrs: attrs}
	e.children = append(e.children, child)
	return child
}

func attr(name, value string) [2]string { return [2]string{name, value} }

// escape matches the attribute escaping of Python's ElementTree.
var escape = strings.NewReplacer(
	"&", "&amp;", "<", "&lt;", ">", "&gt;", `"`, "&quot;",
	"\r", "&#13;", "\n", "&#10;", "\t", "&#09;",
)

func (e *element) write(out *strings.Builder, indent string) {
	out.WriteString(indent + "<" + e.name)
	for _, a := range e.attrs {
		out.WriteString(" " + a[0] + `="` + escape.Replace(a[1]) + `"`)
	}
	if len(e.children) == 0 {
		out.WriteString(" />")
		return
	}
	out.WriteString(">")
	for _, child := range e.children {
		out.WriteString("\n")
		child.write(out, indent+"  ")
	}
	out.WriteString("\n" + indent + "</" + e.name + ">")
}

// XML writes the nmap-style XML report.
func XML(hosts []model.Host, elapsed float64, args string) string {
	root := &element{name: "nmaprun", attrs: [][2]string{
		attr("scanner", "zenscan"), attr("args", text.Clean(args)), attr("version", model.Version),
	}}
	for _, h := range hosts {
		host := root.add("host")
		host.add("status", attr("state", h.Status), attr("reason", h.StatusReason))
		family := "ipv4"
		if strings.Contains(h.IP, ":") {
			family = "ipv6"
		}
		host.add("address", attr("addr", h.IP), attr("addrtype", family))
		if h.Hostname != "" {
			host.add("hostnames").add("hostname", attr("name", text.Clean(h.Hostname)), attr("type", "user"))
		}
		ports := host.add("ports")
		for _, p := range h.Ports {
			port := ports.add("port", attr("protocol", p.Proto), attr("portid", strconv.Itoa(p.Port)))
			port.add("state", attr("state", p.State), attr("reason", p.Reason))
			service := port.add("service", attr("name", text.Clean(p.Service)))
			if p.Product != "" {
				service.attrs = append(service.attrs, attr("product", text.Clean(p.Product)))
			}
			if p.Version != "" {
				service.attrs = append(service.attrs, attr("version", text.Clean(p.Version)))
			}
			for _, s := range p.Scripts {
				port.add("script", attr("id", s.Name), attr("output", text.Clean(s.Output)))
			}
		}
	}
	root.add("runstats").add("finished", attr("elapsed", fmt.Sprintf("%.2f", elapsed)))

	var out strings.Builder
	out.WriteString("<?xml version='1.0' encoding='utf-8'?>\n")
	root.write(&out, "")
	out.WriteString("\n")
	return out.String()
}
