package main

import (
	"net"
	"net/netip"
	"testing"
)

// A collector that is down must not terminate the generator.
func TestExporterSurvivesSendFailure(t *testing.T) {
	listener, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1")})
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()

	exporter, err := NewSFlowExporter(RuntimeCommon{
		Collector:          listener.LocalAddr().String(),
		AgentIP:            net.ParseIP("192.0.2.10"),
		SamplingRate:       4096,
		SamplesPerDatagram: 1,
		Seed:               1,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := exporter.connection.Close(); err != nil {
		t.Fatal(err)
	}

	spec := PacketSpec{
		Internal:    netip.MustParseAddr("10.0.0.42"),
		Peer:        netip.MustParseAddr("198.18.0.1"),
		Direction:   DirectionIncoming,
		Protocol:    ProtocolUDP,
		FrameLength: 900,
	}
	for i := 0; i < 3; i++ {
		if err := exporter.Add(spec); err != nil {
			t.Fatalf("send failure must not be fatal: %v", err)
		}
	}
	stats := exporter.SnapshotAndReset()
	if stats.SendErrors != 3 || stats.Samples != 3 || stats.Datagrams != 0 {
		t.Fatalf("stats=%+v, expected 3 samples, 3 send errors, 0 datagrams", stats)
	}
}
