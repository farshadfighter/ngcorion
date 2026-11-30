package main

import "strconv"

// Facts is everything one collection pass reads, whatever the platform. The
// collector for each system fills it (collect_linux.go, collect_windows.go).
type Facts struct {
	Hostname      string
	OSName        string
	OSFamily      string
	Kernel        string
	Arch          string
	BiosUUID      string
	MACs          []string
	IPs           []string
	CPUCount      int
	MemoryMB      int
	DiskGB        int
	CPUPercent    int
	MemoryPercent int
	DiskPercent   int
	UptimeSeconds int
	Ports         []Port
}

// Port is one listening port. Severity is left empty: the server decides what a
// port is worth, the same way it does for a scanned one.
type Port struct {
	Port     int    `json:"port"`
	Protocol string `json:"protocol"`
	Service  string `json:"service,omitempty"`
	Severity string `json:"severity,omitempty"`
}

// dedupePorts keeps the first of each protocol/port pair.
func dedupePorts(ports []Port) []Port {
	seen := make(map[string]bool, len(ports))
	out := ports[:0]
	for _, p := range ports {
		key := p.Protocol + "/" + strconv.Itoa(p.Port)
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, p)
	}
	return out
}

// clampPercent keeps a measurement inside 0-100, so a rounding slip in one
// platform's arithmetic cannot put "103%" in the inventory.
func clampPercent(v int) int {
	if v < 0 {
		return 0
	}
	if v > 100 {
		return 100
	}
	return v
}

// serviceName is the usual name of a well-known port, so the inventory reads
// "ssh" rather than "22". Anything else is left to the server.
func serviceName(port int) string {
	switch port {
	case 22:
		return "ssh"
	case 80:
		return "http"
	case 443:
		return "https"
	case 3306:
		return "mysql"
	case 5432:
		return "postgresql"
	case 6379:
		return "redis"
	case 8080:
		return "http-alt"
	}
	return ""
}
