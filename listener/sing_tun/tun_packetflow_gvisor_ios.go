//go:build ios && cgo && with_gvisor

package sing_tun

import (
	"context"
	"sync"

	"github.com/metacubex/gvisor/pkg/buffer"
	"github.com/metacubex/gvisor/pkg/tcpip/header"
	"github.com/metacubex/gvisor/pkg/tcpip/link/channel"
	"github.com/metacubex/gvisor/pkg/tcpip/stack"
	"github.com/metacubex/sing-tun"
)

var _ tun.GVisorTun = (*packetFlowTun)(nil)

type packetFlowEndpoint struct {
	*channel.Endpoint
	device *packetFlowTun
	once   sync.Once
}

func (e *packetFlowEndpoint) Attach(dispatcher stack.NetworkDispatcher) {
	e.Endpoint.Attach(dispatcher)
	if dispatcher != nil {
		e.once.Do(func() {
			go e.receive()
			go e.transmit()
		})
	}
}

func (e *packetFlowEndpoint) receive() {
	for {
		data, err := e.device.readRaw()
		if err != nil {
			return
		}
		protocol := header.IPv4ProtocolNumber
		if ipProto(data) == 30 {
			protocol = header.IPv6ProtocolNumber
		}
		packet := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(data)})
		// Apple packetFlow delivers packets with kernel checksum offload metadata removed.
		packet.RXChecksumValidated = true
		e.InjectInbound(protocol, packet)
		packet.DecRef()
	}
}

func (e *packetFlowEndpoint) transmit() {
	for {
		packet := e.ReadContext(context.Background())
		if packet == nil {
			return
		}
		_, _ = e.device.WritePacket(packet)
		packet.DecRef()
	}
}

func (t *packetFlowTun) NewEndpoint() (stack.LinkEndpoint, stack.NICOptions, error) {
	return &packetFlowEndpoint{Endpoint: channel.New(256, t.mtu, ""), device: t}, stack.NICOptions{}, nil
}

func (t *packetFlowTun) WritePacket(packet *stack.PacketBuffer) (int, error) {
	data := make([]byte, 0, packet.Size())
	for _, part := range packet.AsSlices() {
		data = append(data, part...)
	}
	if err := t.writeRaw(data); err != nil {
		return 0, err
	}
	return len(data), nil
}
