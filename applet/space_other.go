//go:build !linux && !darwin

package applet

const (
	internalFlashReserve = 2621440
	usbStorageReserve    = 64 << 20
	tmpfsRuntimeReserve  = 8 << 20
)

func checkSpace(string, int) error                    { return nil }
func checkSpaceWithReserve(string, int, uint64) error { return nil }
