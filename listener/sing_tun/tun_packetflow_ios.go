//go:build ios && cgo

package sing_tun

/*
#include <stdlib.h>
#include "../../../bride.h"
*/
import "C"

import (
	"errors"
	"io"
	"sync/atomic"
	"unsafe"

	"github.com/metacubex/sing/common/buf"
)

type packetFlowTun struct {
	tunInterface unsafe.Pointer
	closed       atomic.Bool
}

func newPacketFlowTun(tunInterface unsafe.Pointer) *packetFlowTun {
	return &packetFlowTun{tunInterface: tunInterface}
}

func (t *packetFlowTun) Close() error {
	t.closed.Store(true)
	return nil
}

func (t *packetFlowTun) BatchRead() ([]*buf.Buffer, error) {
	if t.closed.Load() {
		return nil, io.EOF
	}
	var length C.int
	var proto C.int
	ptr := C.tun_read_packet(t.tunInterface, &length, &proto)
	if ptr == nil || length <= 0 {
		if t.closed.Load() {
			return nil, io.EOF
		}
		return nil, nil
	}
	data := C.GoBytes(ptr, length)
	C.free(ptr)
	return []*buf.Buffer{buf.As(data)}, nil
}

func (t *packetFlowTun) BatchWrite(buffers []*buf.Buffer) error {
	if t.closed.Load() {
		return io.EOF
	}
	for _, b := range buffers {
		payload := b.Bytes()
		if len(payload) == 0 {
			continue
		}
		proto := ipProto(payload)
		ok := C.tun_write_packet(t.tunInterface, unsafe.Pointer(unsafe.SliceData(payload)), C.int(len(payload)), C.int(proto))
		if ok == 0 {
			return errors.New("tun_write_packet failed")
		}
	}
	return nil
}

func (t *packetFlowTun) Read(p []byte) (int, error) {
	if t.closed.Load() {
		return 0, io.EOF
	}
	packets, err := t.BatchRead()
	if err != nil {
		return 0, err
	}
	if len(packets) == 0 {
		return 0, io.EOF
	}
	n := copy(p, packets[0].Bytes())
	return n, nil
}

func (t *packetFlowTun) Write(p []byte) (int, error) {
	if t.closed.Load() {
		return 0, io.EOF
	}
	if len(p) == 0 {
		return 0, nil
	}
	proto := ipProto(p)
	ok := C.tun_write_packet(t.tunInterface, unsafe.Pointer(unsafe.SliceData(p)), C.int(len(p)), C.int(proto))
	if ok == 0 {
		return 0, errors.New("tun_write_packet failed")
	}
	return len(p), nil
}

func ipProto(packet []byte) int {
	if len(packet) == 0 {
		return 0
	}
	switch packet[0] >> 4 {
	case 4:
		return 2
	case 6:
		return 30
	default:
		return 0
	}
}
