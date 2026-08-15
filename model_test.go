package main

import (
	"math"
	"math/rand"
	"net/netip"
	"testing"
	"time"
)

func TestAttackRateCurve(t *testing.T) {
	model := AttackModel{Config: RuntimeAttack{
		PeakRateBPS: 100,
		RampUp:      10 * time.Second,
		Hold:        20 * time.Second,
		RampDown:    10 * time.Second,
	}}

	checks := []struct {
		at   time.Duration
		want float64
	}{
		{0, 0},
		{5 * time.Second, 50},
		{10 * time.Second, 100},
		{25 * time.Second, 100},
		{35 * time.Second, 50},
		{40 * time.Second, 0},
	}
	for _, check := range checks {
		if got := model.RateAt(check.at); got != check.want {
			t.Fatalf("RateAt(%s)=%f, expected %f", check.at, got, check.want)
		}
	}
}

func TestAmbientOneSampleBudget(t *testing.T) {
	prefix := netip.MustParsePrefix("10.0.0.1/32")
	peer := netip.MustParsePrefix("198.18.0.0/15")
	cfg := RuntimeAmbient{
		Common: RuntimeCommon{
			SamplingRate: 10,
			Seed:         1,
			Packet: RuntimePacket{
				MeanSize: 1000,
				MinSize:  1000,
				MaxSize:  1000,
			},
			Protocols: ProtocolMix{UDP: 1},
		},
		Networks: []RuntimeAmbientNetwork{{
			Prefix:        prefix,
			IncomingShare: 1,
			RateBPS:       80000,
			Hosts:         1,
			Correlation:   0.9,
			PeerPrefixes:  []netip.Prefix{peer},
		}},
	}
	model, err := NewAmbientModel(cfg)
	if err != nil {
		t.Fatal(err)
	}
	result, err := model.Tick(time.Second, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(result.Packets) != 1 {
		t.Fatalf("generated %d samples, expected 1", len(result.Packets))
	}
	if result.Packets[0].FrameLength != 1000 {
		t.Fatalf("frame length=%d, expected 1000", result.Packets[0].FrameLength)
	}
}

func TestAddressGenerationStaysInsidePrefix(t *testing.T) {
	rng := rand.New(rand.NewSource(1))
	prefixes := []netip.Prefix{
		netip.MustParsePrefix("10.0.0.0/24"),
		netip.MustParsePrefix("2001:db8:10::/64"),
	}
	for _, prefix := range prefixes {
		addresses, err := generateAddresses(prefix, 32, rng)
		if err != nil {
			t.Fatal(err)
		}
		for _, address := range addresses {
			if !prefix.Contains(address) {
				t.Fatalf("%s is outside %s", address, prefix)
			}
		}
	}
}

func TestAmbientBidirectionalShares(t *testing.T) {
	prefix := netip.MustParsePrefix("10.0.0.1/32")
	peer := netip.MustParsePrefix("198.18.0.0/15")
	cfg := RuntimeAmbient{
		Common: RuntimeCommon{
			SamplingRate: 10,
			Seed:         1,
			Packet: RuntimePacket{
				MeanSize: 1000,
				MinSize:  1000,
				MaxSize:  1000,
			},
			Protocols: ProtocolMix{UDP: 1},
		},
		Networks: []RuntimeAmbientNetwork{{
			Prefix:        prefix,
			IncomingShare: 0.75,
			OutgoingShare: 0.25,
			RateBPS:       320000,
			Hosts:         1,
			Correlation:   0.9,
			PeerPrefixes:  []netip.Prefix{peer},
		}},
	}
	model, err := NewAmbientModel(cfg)
	if err != nil {
		t.Fatal(err)
	}
	result, err := model.Tick(time.Second, 10)
	if err != nil {
		t.Fatal(err)
	}

	var incoming, outgoing int
	for _, packet := range result.Packets {
		switch packet.Direction {
		case DirectionIncoming:
			incoming++
		case DirectionOutgoing:
			outgoing++
		}
	}
	if incoming != 3 || outgoing != 1 {
		t.Fatalf("generated incoming=%d outgoing=%d, expected 3/1", incoming, outgoing)
	}
	if result.TargetIncomingBPS != 240000 || result.TargetOutgoingBPS != 80000 {
		t.Fatalf("target split=%f/%f, expected 240000/80000", result.TargetIncomingBPS, result.TargetOutgoingBPS)
	}
}

func TestSampleBudgetBacklogIsCapped(t *testing.T) {
	var budget SampleBudget
	credit := 1e9 / 8 * 0.1 / 1000
	for i := 0; i < 100; i++ {
		budget.AddRate(1e9, 100*time.Millisecond, 1000, 1518)
	}
	if budget.Bytes > credit*budgetBacklogTicks {
		t.Fatalf("backlog=%f, expected at most %f", budget.Bytes, credit*budgetBacklogTicks)
	}

	// A low-rate host must still be able to accumulate one frame.
	var slow SampleBudget
	for i := 0; i < 1000; i++ {
		slow.AddRate(1000, 100*time.Millisecond, 1000, 1518)
	}
	if math.Abs(slow.Bytes-12.5) > 1e-9 {
		t.Fatalf("low-rate backlog=%f, expected 12.5", slow.Bytes)
	}
}

func TestAmbientClippingKeepsAllNetworksServed(t *testing.T) {
	network := func(cidr string) RuntimeAmbientNetwork {
		return RuntimeAmbientNetwork{
			Prefix:        netip.MustParsePrefix(cidr),
			IncomingShare: 1,
			RateBPS:       1e9,
			Hosts:         4,
			Zipf:          1.1,
			PeerPrefixes:  []netip.Prefix{netip.MustParsePrefix("198.18.0.0/15")},
		}
	}
	cfg := RuntimeAmbient{
		Common: RuntimeCommon{
			SamplingRate: 1000,
			Seed:         7,
			Packet:       RuntimePacket{MeanSize: 1000, MinSize: 1000, MaxSize: 1000},
			Protocols:    ProtocolMix{UDP: 1},
		},
		Networks: []RuntimeAmbientNetwork{network("10.0.0.0/24"), network("10.1.0.0/24")},
	}
	model, err := NewAmbientModel(cfg)
	if err != nil {
		t.Fatal(err)
	}

	served := map[string]int{}
	var target float64
	for i := 0; i < 20; i++ {
		result, err := model.Tick(100*time.Millisecond, 5)
		if err != nil {
			t.Fatal(err)
		}
		target = result.TargetBPS
		for _, packet := range result.Packets {
			if netip.MustParsePrefix("10.0.0.0/24").Contains(packet.Internal) {
				served["first"]++
			} else {
				served["second"]++
			}
		}
	}
	if served["first"] == 0 || served["second"] == 0 {
		t.Fatalf("clipping starved a network: first=%d second=%d", served["first"], served["second"])
	}
	if target != 2e9 {
		t.Fatalf("target=%f, expected the full 2e9 even when clipped", target)
	}
}

func TestAmbientClippingKeepsBothDirectionsServed(t *testing.T) {
	cfg := RuntimeAmbient{
		Common: RuntimeCommon{
			SamplingRate: 10,
			Seed:         1,
			Packet:       RuntimePacket{MeanSize: 1000, MinSize: 1000, MaxSize: 1000},
			Protocols:    ProtocolMix{UDP: 1},
		},
		Networks: []RuntimeAmbientNetwork{{
			Prefix:        netip.MustParsePrefix("10.0.0.1/32"),
			IncomingShare: 0.5,
			OutgoingShare: 0.5,
			RateBPS:       160000,
			Hosts:         1,
			PeerPrefixes:  []netip.Prefix{netip.MustParsePrefix("198.18.0.0/15")},
		}},
	}
	model, err := NewAmbientModel(cfg)
	if err != nil {
		t.Fatal(err)
	}

	served := map[Direction]int{}
	for range 10 {
		result, err := model.Tick(time.Second, 1)
		if err != nil {
			t.Fatal(err)
		}
		if len(result.Packets) != 1 {
			t.Fatalf("generated %d samples, expected 1", len(result.Packets))
		}
		served[result.Packets[0].Direction]++
	}
	if served[DirectionIncoming] != 5 || served[DirectionOutgoing] != 5 {
		t.Fatalf("clipping skewed directions: incoming=%d outgoing=%d, expected 5/5",
			served[DirectionIncoming], served[DirectionOutgoing])
	}
}
