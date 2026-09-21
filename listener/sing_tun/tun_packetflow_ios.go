//go:build ios && cgo

package sing_tun

/*
#include <stdlib.h>
void* tun_read_packet(void *tun_interface, int *length, int *proto);
int tun_write_packet(void *tun_interface, const void *data, int length, int proto);
*/
import "C"

import (
	"encoding/binary"
	"errors"
	"io"
	"sync/atomic"
	"unsafe"

	"github.com/metacubex/sing/common/buf"
)

type packetFlowTun struct {
	tunInterface unsafe.Pointer
	closed       atomic.Bool
	mtu          uint32
}

func newPacketFlowTun(pointer unsafe.Pointer, mtu uint32) *packetFlowTun {
	return &packetFlowTun{tunInterface: pointer, mtu: mtu}
}

func (t *packetFlowTun) File() any    { return nil }
func (t *packetFlowTun) IsTap() bool  { return false }
func (t *packetFlowTun) Name() string { return "packetFlow" }
func (t *packetFlowTun) Close() error {
	t.closed.Store(true)
	return nil
}

func (t *packetFlowTun) readRaw() ([]byte, error) {
	for !t.closed.Load() {
		var length, proto C.int
		pointer := C.tun_read_packet(t.tunInterface, &length, &proto)
		if pointer == nil {
			return nil, io.EOF
		}
		data := C.GoBytes(pointer, length)
		C.free(pointer)
		if ipProto(data) != 0 {
			return data, nil
		}
	}
	return nil, io.EOF
}

// Darwin's batch interface carries raw IP; only Read/Write include the PI header.
func (t *packetFlowTun) BatchRead() ([]*buf.Buffer, error) {
	data, err := t.readRaw()
	if err != nil {
		return nil, err
	}
	packet := buf.NewSize(len(data))
	_, _ = packet.Write(data)
	return []*buf.Buffer{packet}, nil
}

func (t *packetFlowTun) BatchWrite(packets []*buf.Buffer) error {
	for _, packet := range packets {
		if err := t.writeRaw(packet.Bytes()); err != nil {
			return err
		}
	}
	return nil
}

func (t *packetFlowTun) Read(p []byte) (int, error) {
	data, err := t.readRaw()
	if err != nil {
		return 0, err
	}
	if len(p) < len(data)+4 {
		return 0, io.ErrShortBuffer
	}
	binary.BigEndian.PutUint32(p[:4], uint32(ipProto(data)))
	return 4 + copy(p[4:], data), nil
}

func (t *packetFlowTun) Write(p []byte) (int, error) {
	if len(p) < 4 {
		return 0, io.ErrShortBuffer
	}
	if err := t.writeRaw(p[4:]); err != nil {
		return 0, err
	}
	return len(p), nil
}

func (t *packetFlowTun) writeRaw(data []byte) error {
	if t.closed.Load() {
		return io.EOF
	}
	proto := ipProto(data)
	if proto == 0 {
		return errors.New("invalid IP packet")
	}
	if C.tun_write_packet(t.tunInterface, unsafe.Pointer(unsafe.SliceData(data)), C.int(len(data)), C.int(proto)) == 0 {
		return errors.New("packetFlow write failed")
	}
	return nil
}

func ipProto(data []byte) int {
	if len(data) == 0 {
		return 0
	}
	switch data[0] >> 4 {
	case 4:
		return 2
	case 6:
		return 30
	}
	return 0
}
