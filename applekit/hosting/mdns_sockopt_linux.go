//go:build linux

package hosting

import "golang.org/x/sys/unix"

// setMdnsSockopts sets only SO_REUSEADDR on Linux so unprivileged processes can
// share UDP 5353 with avahi-daemon or systemd-resolved across different UIDs.
func setMdnsSockopts(fd uintptr) error {
	return unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_REUSEADDR, 1)
}
