package hosting

import (
	"encoding/hex"
	"net"
	"strings"
)

type interfaceAddress struct {
	name string
	ip   net.IP
}

// Docker bridges stay in the complete inventory, but not the suggested links.
func interfaceIpv4s(addresses []interfaceAddress) (all, preferred []net.IP) {
	all = []net.IP{net.IPv4(127, 0, 0, 1)}
	preferred = append(preferred, all...)
	for _, address := range addresses {
		ip := address.ip
		if ip.To4() != nil && !ip.IsLoopback() && !ip.IsUnspecified() {
			all = append(all, ip)
			if !dockerBridge(address.name) {
				preferred = append(preferred, ip)
			}
		}
	}
	return all, preferred
}

func interfaceNames(addresses []interfaceAddress) map[string]string {
	names := make(map[string]string, len(addresses))
	for _, address := range addresses {
		if address.name == "" {
			continue
		}
		ip := address.ip.String()
		if name, exists := names[ip]; exists && name != address.name {
			// A URL for a shared IP does not identify a single interface.
			names[ip] = ""
			continue
		}
		names[ip] = address.name
	}
	return names
}

func dockerBridge(name string) bool {
	if name == "docker0" || name == "docker_gwbridge" || name == "vEthernet (DockerNAT)" {
		return true
	}
	suffix, ok := strings.CutPrefix(name, "br-")
	if !ok || len(suffix) != 12 {
		return false
	}
	_, err := hex.DecodeString(suffix)
	return err == nil
}
