//go:build linux

package main

import (
	"bufio"
	"context"
	"net"
	"os"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// Collect reads the machine's facts. `withUsage` adds the measurements that
// cost a moment (a CPU sample), which enrolment does not need.
func Collect(ctx context.Context, withUsage bool) Facts {
	f := Facts{
		OSFamily: "linux",
		Arch:     runtime.GOARCH,
		CPUCount: runtime.NumCPU(),
	}
	f.Hostname, _ = os.Hostname()
	f.OSName = readOSName()
	f.Kernel = readKernel()
	f.BiosUUID = readTrimmed("/sys/class/dmi/id/product_uuid")
	f.MACs, f.IPs = addresses()
	f.MemoryMB, f.MemoryPercent = memory()
	f.DiskGB, f.DiskPercent = disk()
	f.UptimeSeconds = uptime()
	if withUsage {
		f.CPUPercent = cpuPercent(ctx, 200*time.Millisecond)
		if ctx.Err() == nil {
			f.Ports = listeningPorts()
		}
	}
	return f
}

func readTrimmed(path string) string {
	data, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(data))
}

// readOSName returns the distribution's own name, e.g. "Ubuntu 22.04.4 LTS".
func readOSName() string {
	data, err := os.ReadFile("/etc/os-release")
	if err != nil {
		return ""
	}
	for _, line := range strings.Split(string(data), "\n") {
		if strings.HasPrefix(line, "PRETTY_NAME=") {
			return strings.Trim(strings.TrimPrefix(line, "PRETTY_NAME="), `"`)
		}
	}
	return ""
}

// readKernel asks uname(2) rather than shelling out.
func readKernel() string {
	var uts syscall.Utsname
	if err := syscall.Uname(&uts); err != nil {
		return ""
	}
	var b []byte
	for _, c := range uts.Release {
		if c == 0 {
			break
		}
		b = append(b, byte(c))
	}
	return string(b)
}

// addresses lists the interfaces that are up and not loopback: the MAC
// addresses, and the IPv4 addresses the inventory matches on.
func addresses() ([]string, []string) {
	var macs, ips []string
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil, nil
	}
	for _, iface := range ifaces {
		if iface.Flags&net.FlagLoopback != 0 || iface.Flags&net.FlagUp == 0 {
			continue
		}
		if len(iface.HardwareAddr) >= 6 {
			macs = append(macs, iface.HardwareAddr.String())
		}
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, addr := range addrs {
			var ip net.IP
			switch v := addr.(type) {
			case *net.IPNet:
				ip = v.IP
			case *net.IPAddr:
				ip = v.IP
			}
			if ip == nil || ip.To4() == nil || ip.IsLoopback() || ip.IsLinkLocalUnicast() {
				continue
			}
			ips = append(ips, ip.String())
		}
	}
	return macs, ips
}

func memory() (int, int) {
	file, err := os.Open("/proc/meminfo")
	if err != nil {
		return 0, 0
	}
	defer file.Close()
	total, available := 0, 0
	scanner := bufio.NewScanner(file)
	for scanner.Scan() {
		fields := strings.Fields(scanner.Text())
		if len(fields) < 2 {
			continue
		}
		value, _ := strconv.Atoi(fields[1])
		switch fields[0] {
		case "MemTotal:":
			total = value
		case "MemAvailable:":
			available = value
		}
	}
	if total == 0 {
		return 0, 0
	}
	used := total - available
	return total / 1024, clampPercent(used * 100 / total)
}

func disk() (int, int) {
	var stat syscall.Statfs_t
	if err := syscall.Statfs("/", &stat); err != nil {
		return 0, 0
	}
	total := stat.Blocks * uint64(stat.Bsize)
	free := stat.Bavail * uint64(stat.Bsize)
	if total == 0 {
		return 0, 0
	}
	used := total - free
	return int(total / (1 << 30)), clampPercent(int(used * 100 / total))
}

func uptime() int {
	data, err := os.ReadFile("/proc/uptime")
	if err != nil {
		return 0
	}
	fields := strings.Fields(string(data))
	if len(fields) == 0 {
		return 0
	}
	seconds, _ := strconv.ParseFloat(fields[0], 64)
	return int(seconds)
}

// cpuPercent samples /proc/stat twice: the first read is the machine's whole
// history and says nothing about now.
func cpuPercent(ctx context.Context, sample time.Duration) int {
	firstIdle, firstTotal, ok := readCPUStat()
	if !ok {
		return 0
	}
	select {
	case <-ctx.Done():
		return 0
	case <-time.After(sample):
	}
	secondIdle, secondTotal, ok := readCPUStat()
	if !ok || secondTotal <= firstTotal || secondIdle < firstIdle {
		return 0
	}
	total := secondTotal - firstTotal
	idle := secondIdle - firstIdle
	if idle > total {
		return 0
	}
	return clampPercent(int((total - idle) * 100 / total))
}

func readCPUStat() (idle, total uint64, ok bool) {
	data, err := os.ReadFile("/proc/stat")
	if err != nil {
		return 0, 0, false
	}
	for _, line := range strings.Split(string(data), "\n") {
		if !strings.HasPrefix(line, "cpu ") {
			continue
		}
		fields := strings.Fields(line)[1:]
		for i, field := range fields {
			value, err := strconv.ParseUint(field, 10, 64)
			if err != nil {
				continue
			}
			total += value
			if i == 3 || i == 4 { // idle, iowait
				idle += value
			}
		}
		return idle, total, true
	}
	return 0, 0, false
}

// listeningPorts reads the kernel's TCP tables for sockets in LISTEN (0A).
func listeningPorts() []Port {
	return dedupePorts(append(parseProcNet("/proc/net/tcp", "tcp"), parseProcNet("/proc/net/tcp6", "tcp")...))
}

func parseProcNet(path, protocol string) []Port {
	file, err := os.Open(path)
	if err != nil {
		return nil
	}
	defer file.Close()
	var ports []Port
	scanner := bufio.NewScanner(file)
	first := true
	for scanner.Scan() {
		if first {
			first = false
			continue
		}
		fields := strings.Fields(scanner.Text())
		if len(fields) < 4 {
			continue
		}
		// local_address is HEXIP:HEXPORT; the state follows it.
		parts := strings.Split(fields[1], ":")
		if len(parts) != 2 {
			continue
		}
		if protocol == "tcp" && fields[3] != "0A" { // 0A = TCP_LISTEN
			continue
		}
		number, err := strconv.ParseInt(parts[1], 16, 32)
		if err != nil || number <= 0 {
			continue
		}
		ports = append(ports, Port{Port: int(number), Protocol: protocol,
			Service: serviceName(int(number))})
	}
	return dedupePorts(ports)
}
