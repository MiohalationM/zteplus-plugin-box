//go:build linux || darwin

package applet

import (
	"os"
	"syscall"
)

const (
	internalFlashReserve = 2621440 // 2.5 MiB hard floor
	usbStorageReserve    = 64 << 20
	tmpfsRuntimeReserve  = 8 << 20 // 8 MiB tmpfs floor matching rpkghost
)

func checkSpace(dir string, size int) error {
	reserve := uint64(internalFlashReserve)
	if os.Getenv("RPKG_STORAGE_TIER") == "usb" {
		reserve = usbStorageReserve
	}
	return checkSpaceWithReserve(dir, size, reserve)
}

func checkSpaceWithReserve(dir string, size int, reserve uint64) error {
	var s syscall.Statfs_t
	if err := syscall.Statfs(dir, &s); err != nil {
		return err
	}
	if reserve == 0 {
		reserve = internalFlashReserve
		if os.Getenv("RPKG_STORAGE_TIER") == "usb" {
			reserve = usbStorageReserve
		}
	}
	if size < 0 {
		size = 0
	}
	block := uint64(s.Bsize)
	if block == 0 || uint64(s.Bavail)*block < reserve+uint64(size)+2*block {
		return errInsufficientSpace
	}
	return nil
}
