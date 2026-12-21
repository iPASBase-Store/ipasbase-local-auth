//go:build android && cgo

package hosting

/*
#include <ifaddrs.h>
#include <netinet/in.h>
*/
import "C"

import (
	"net"
	"os"
	"unsafe"
)

// Android restricts the netlink requests used by net.Interfaces. Bionic's
// getifaddrs uses the platform's supported interface-discovery path (API 24+).
func localInterfaceAddresses() ([]interfaceAddress, error) {
	var head *C.struct_ifaddrs
	if result, err := C.getifaddrs(&head); result != 0 {
		return nil, os.NewSyscallError("getifaddrs", err)
	}
	defer C.freeifaddrs(head)
	var result []interfaceAddress
	for entry := head; entry != nil; entry = entry.ifa_next {
		if entry.ifa_addr == nil {
			continue
		}
		var ip net.IP
		switch entry.ifa_addr.sa_family {
		case C.AF_INET:
			address := (*C.struct_sockaddr_in)(unsafe.Pointer(entry.ifa_addr))
			bytes := (*[net.IPv4len]byte)(unsafe.Pointer(&address.sin_addr))
			ip = net.IPv4(bytes[0], bytes[1], bytes[2], bytes[3])
		case C.AF_INET6:
			address := (*C.struct_sockaddr_in6)(unsafe.Pointer(entry.ifa_addr))
			bytes := (*[net.IPv6len]byte)(unsafe.Pointer(&address.sin6_addr))
			ip = append(net.IP(nil), bytes[:]...)
		default:
			continue
		}
		result = append(result, interfaceAddress{C.GoString(entry.ifa_name), ip})
	}
	return result, nil
}
