//go:build darwin || freebsd || netbsd || openbsd

package hosting

import "golang.org/x/sys/unix"

// setMdnsSockopts sets both SO_REUSEADDR and SO_REUSEPORT on BSD/macOS to share
// UDP 5353 alongside mDNSResponder.
func setMdnsSockopts(fd uintptr) error {
	if err := unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_REUSEADDR, 1); err != nil {
		return err
	}
	return unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_REUSEPORT, 1)
}
