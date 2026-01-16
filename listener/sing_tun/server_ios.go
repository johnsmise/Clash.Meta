//go:build ios && cgo

package sing_tun

import (
	"unsafe"

	tun "github.com/metacubex/sing-tun"
)

var iosTunInterface unsafe.Pointer

func SetIOSTunInterface(ptr unsafe.Pointer) {
	iosTunInterface = ptr
}

func tunNew(options tun.Options) (tun.Tun, error) {
	if iosTunInterface != nil {
		return newPacketFlowTun(iosTunInterface), nil
	}
	return tun.New(options)
}

