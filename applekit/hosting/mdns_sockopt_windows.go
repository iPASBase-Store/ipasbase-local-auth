//go:build windows

package hosting

import "golang.org/x/sys/windows"

// setMdnsSockopts sets SO_REUSEADDR on Windows to share UDP 5353 with dnscache.
func setMdnsSockopts(fd uintptr) error {
	return windows.SetsockoptInt(windows.Handle(fd), windows.SOL_SOCKET, windows.SO_REUSEADDR, 1)
}
