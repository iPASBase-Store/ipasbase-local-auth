//go:build !android || !cgo

package hosting

import "net"

func localInterfaceAddresses() ([]interfaceAddress, error) {
	interfaces, err := net.Interfaces()
	if err != nil {
		return nil, err
	}
	var result []interfaceAddress
	for _, iface := range interfaces {
		addresses, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, address := range addresses {
			ip, _, err := net.ParseCIDR(address.String())
			if err == nil {
				result = append(result, interfaceAddress{iface.Name, ip})
			}
		}
	}
	return result, nil
}
