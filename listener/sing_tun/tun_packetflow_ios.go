//go:build ios && cgo

package sing_tun

/*
#include <stdlib.h>
#include <string.h>

void* tun_read_packet(void *tun_interface, int *length, int *proto);
int tun_write_packet(void *tun_interface, const void *data, int length, int proto);
*/
import "C"

import (
	"errors"
	"fmt"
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
	fmt.Println("[PacketFlow] newPacketFlowTun created")
	return &packetFlowTun{
		tunInterface: tunInterface,
	}
}

func (t *packetFlowTun) File() any {
	return nil
}

func (t *packetFlowTun) IsTap() bool {
	return false
}

func (t *packetFlowTun) Name() string {
	return "packetFlow"
}

func (t *packetFlowTun) Close() error {
	fmt.Println("[PacketFlow] Close called")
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
	if ptr == nil {
		return nil, nil
	}

	data := C.GoBytes(ptr, length)
	C.free(ptr)

	if len(data) > 0 {
		// IPv4: AF_INET = 2 -> 00 00 00 02 (Big Endian)
		// IPv6: AF_INET6 = 30 -> 00 00 00 1E (Big Endian)
		
		newBuf := buf.NewSize(len(data) + 4)
		header := newBuf.Extend(4)
		
		if data[0]>>4 == 6 {
			// IPv6: AF_INET6 = 30 -> 00 00 00 1E
			// Drop IPv6 to avoid potential OOM or routing loops if not supported
			// fmt.Println("[PacketFlow] Dropping IPv6 packet")
			newBuf.Release()
			return nil, nil
		} else {
			// IPv4: AF_INET = 2 -> 00 00 00 02
			header[0] = 0
			header[1] = 0
			header[2] = 0
			header[3] = 2
		}

		newBuf.Write(data)
		fmt.Printf("[PacketFlow] BatchRead prepended Big Endian PI: %02X %02X %02X %02X Payload: %X\n", header[0], header[1], header[2], header[3], data[:min(20, len(data))])
		return []*buf.Buffer{newBuf}, nil
	}

	return nil, nil
}

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}

func (t *packetFlowTun) BatchWrite(buffers []*buf.Buffer) error {
	if t.closed.Load() {
		return io.EOF
	}
	for _, b := range buffers {
		payload := b.Bytes()

		if len(payload) == 0 {
			b.Release()
			continue
		}

		firstByte := payload[0]
		isRawIP := (firstByte>>4 == 4) || (firstByte>>4 == 6)

		if !isRawIP {
			if len(payload) >= 4 {
				fmt.Printf("[PacketFlow] Stripping PI header: %02X %02X %02X %02X\n", payload[0], payload[1], payload[2], payload[3])
				payload = payload[4:]
			} else {
				fmt.Printf("[PacketFlow] Packet too short: len=%d data=%X\n", len(payload), payload)
				b.Release()
				continue
			}
		}

		proto := ipProto(payload)
		fmt.Printf("[PacketFlow] Write packet len=%d proto=%d Payload: %X\n", len(payload), proto, payload[:min(20, len(payload))])
		ok := C.tun_write_packet(t.tunInterface, unsafe.Pointer(unsafe.SliceData(payload)), C.int(len(payload)), C.int(proto))

		b.Release()

		if ok == 0 {
			fmt.Printf("[PacketFlow] tun_write_packet failed for len=%d proto=%d\n", len(payload), proto)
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
		return 0, nil
	}
	
	n := copy(p, packets[0].Bytes())
	packets[0].Release()
	return n, nil
}

func (t *packetFlowTun) Write(p []byte) (int, error) {
	if t.closed.Load() {
		return 0, io.EOF
	}
	if len(p) == 0 {
		return 0, nil
	}
	
	payload := p
	if len(payload) > 0 {
		firstByte := payload[0]
		isRawIP := (firstByte>>4 == 4) || (firstByte>>4 == 6)

		if !isRawIP {
			if len(payload) >= 4 {
				fmt.Printf("[PacketFlow] Write (Single) Stripping PI header: %02X %02X %02X %02X\n", payload[0], payload[1], payload[2], payload[3])
				payload = payload[4:]
			} else {
				fmt.Printf("[PacketFlow] Write (Single) Packet too short: len=%d data=%X\n", len(payload), payload)
				return 0, nil
			}
		}
	}

	proto := ipProto(payload)
	fmt.Printf("[PacketFlow] Write (Single) packet len=%d proto=%d Payload: %X\n", len(payload), proto, payload[:min(20, len(payload))])
	ok := C.tun_write_packet(t.tunInterface, unsafe.Pointer(unsafe.SliceData(payload)), C.int(len(payload)), C.int(proto))
	if ok == 0 {
		return 0, errors.New("tun_write_packet failed")
	}
	return len(p), nil
}

func ipProto(packet []byte) int {
	if len(packet) == 0 {
		return 2 // AF_INET
	}
	switch packet[0] >> 4 {
	case 4:
		return 2 // AF_INET
	case 6:
		return 30 // AF_INET6
	}
	return 2
}
