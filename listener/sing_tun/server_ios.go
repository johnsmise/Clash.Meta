//go:build ios && cgo

package sing_tun

import (
	"runtime"
	"unsafe"

	"github.com/metacubex/sing-tun"
)

var iosTunInterface unsafe.Pointer

func SetIOSTunInterface(tunInterface unsafe.Pointer) {
	iosTunInterface = tunInterface
}

func tunNew(options tun.Options) (tun.Tun, error) {
	if runtime.GOOS == "ios" && iosTunInterface != nil {
		return newPacketFlowTun(iosTunInterface, options.MTU), nil
	}
	return tun.New(options)
}
