package main

import (
	"fmt"
	"math"
	"math/rand"
	"net/netip"
	"sort"
	"time"
)

type AR1 struct {
	Correlation float64
	Sigma       float64
	Value       float64
}

func (a *AR1) Step(rng *rand.Rand) float64 {
	if a.Sigma == 0 {
		a.Value = 0
		return 0
	}
	innovationScale := a.Sigma * math.Sqrt(1-a.Correlation*a.Correlation)
	a.Value = a.Correlation*a.Value + innovationScale*rng.NormFloat64()
	return a.Value
}

// budgetBacklogTicks bounds the arrears a budget may carry between ticks.
const budgetBacklogTicks = 4

type SampleBudget struct {
	Bytes         float64
	NextFrameSize int
}

// AddRate credits one interval of traffic. The backlog is capped so that a
// clipped or delayed tick is not repaid later as a single burst; the floor of
// two maximum frames keeps low-rate hosts able to reach one sample.
func (b *SampleBudget) AddRate(rateBPS float64, interval time.Duration, samplingRate uint32, maxFrameSize int) {
	credit := rateBPS / 8 * interval.Seconds() / float64(samplingRate)
	b.Bytes += credit
	if limit := math.Max(credit*budgetBacklogTicks, float64(2*maxFrameSize)); b.Bytes > limit {
		b.Bytes = limit
	}
}

func (b *SampleBudget) Take(sampler *PacketSizeSampler, minimum int) (int, bool) {
	if b.NextFrameSize == 0 || b.NextFrameSize < minimum {
		b.NextFrameSize = sampler.Next(minimum)
	}
	if b.Bytes < float64(b.NextFrameSize) {
		return 0, false
	}
	frameSize := b.NextFrameSize
	b.Bytes -= float64(frameSize)
	b.NextFrameSize = sampler.Next(minimum)
	return frameSize, true
}

type AmbientHostState struct {
	Address          netip.Addr
	BaseWeight       float64
	Noise            AR1
	IncomingBudget   SampleBudget
	OutgoingBudget   SampleBudget
	LastRate         float64
	LastIncomingRate float64
	LastOutgoingRate float64
}

type AmbientNetworkState struct {
	Config      RuntimeAmbientNetwork
	GlobalNoise AR1
	Hosts       []AmbientHostState
}

type AmbientModel struct {
	Networks     []AmbientNetworkState
	RNG          *rand.Rand
	Sampler      PacketSizeSampler
	Chooser      ProtocolChooser
	SamplingRate uint32

	// emitOrder is a flat view of every host. The cursors remember the next
	// host and direction after clipping so neither is persistently starved.
	emitOrder     []hostRef
	emitCursor    int
	emitDirection int
}

type hostRef struct {
	network int
	host    int
}

var ambientDirections = [...]Direction{DirectionIncoming, DirectionOutgoing}

type PacketSpec struct {
	Internal        netip.Addr
	Peer            netip.Addr
	Direction       Direction
	Protocol        Protocol
	FrameLength     int
	DestinationPort uint16
	TCPFlags        string
}

type TickResult struct {
	Packets           []PacketSpec
	TargetBPS         float64
	TargetIncomingBPS float64
	TargetOutgoingBPS float64
	TopAddress        netip.Addr
	TopRateBPS        float64
}

func NewAmbientModel(cfg RuntimeAmbient) (*AmbientModel, error) {
	rng := rand.New(rand.NewSource(cfg.Common.Seed))
	chooser, err := NewProtocolChooser(cfg.Common.Protocols)
	if err != nil {
		return nil, err
	}
	model := &AmbientModel{
		RNG:          rng,
		Sampler:      NewPacketSizeSampler(cfg.Common.Packet, rng),
		Chooser:      chooser,
		SamplingRate: cfg.Common.SamplingRate,
	}

	for _, networkCfg := range cfg.Networks {
		addresses, err := generateAddresses(networkCfg.Prefix, networkCfg.Hosts, rng)
		if err != nil {
			return nil, err
		}
		state := AmbientNetworkState{
			Config: networkCfg,
			GlobalNoise: AR1{
				Correlation: networkCfg.Correlation,
				Sigma:       networkCfg.TotalNoise,
			},
		}
		for rank, address := range addresses {
			weight := 1.0
			if networkCfg.Zipf > 0 {
				weight = 1 / math.Pow(float64(rank+1), networkCfg.Zipf)
			}
			state.Hosts = append(state.Hosts, AmbientHostState{
				Address:    address,
				BaseWeight: weight,
				Noise: AR1{
					Correlation: networkCfg.Correlation,
					Sigma:       networkCfg.HostNoise,
				},
			})
		}
		model.Networks = append(model.Networks, state)
	}
	for networkIndex, network := range model.Networks {
		for hostIndex := range network.Hosts {
			model.emitOrder = append(model.emitOrder, hostRef{network: networkIndex, host: hostIndex})
		}
	}
	return model, nil
}

// Tick advances the model by one interval. Every host is accounted for before
// any packet is emitted, so the reported target rates and the credited budgets
// cover the whole configuration even when maxSamples clips the emission.
func (m *AmbientModel) Tick(interval time.Duration, maxSamples int) (TickResult, error) {
	result := TickResult{Packets: make([]PacketSpec, 0, 128)}
	maxFrameSize := m.Sampler.Config.MaxSize

	for networkIndex := range m.Networks {
		network := &m.Networks[networkIndex]
		globalFactor := math.Exp(network.GlobalNoise.Step(m.RNG))
		globalFactor = clamp(globalFactor, 0.80, 1.20)
		networkRate := network.Config.RateBPS * globalFactor
		networkIncomingRate := networkRate * network.Config.IncomingShare
		networkOutgoingRate := networkRate * network.Config.OutgoingShare
		result.TargetBPS += networkRate
		result.TargetIncomingBPS += networkIncomingRate
		result.TargetOutgoingBPS += networkOutgoingRate

		scores := make([]float64, len(network.Hosts))
		scoreTotal := 0.0
		for i := range network.Hosts {
			host := &network.Hosts[i]
			score := host.BaseWeight * math.Exp(host.Noise.Step(m.RNG))
			scores[i] = score
			scoreTotal += score
		}
		for i := range network.Hosts {
			host := &network.Hosts[i]
			hostShare := scores[i] / scoreTotal
			host.LastIncomingRate = networkIncomingRate * hostShare
			host.LastOutgoingRate = networkOutgoingRate * hostShare
			host.LastRate = host.LastIncomingRate + host.LastOutgoingRate
			if host.LastRate > result.TopRateBPS {
				result.TopRateBPS = host.LastRate
				result.TopAddress = host.Address
			}

			host.IncomingBudget.AddRate(host.LastIncomingRate, interval, m.SamplingRate, maxFrameSize)
			host.OutgoingBudget.AddRate(host.LastOutgoingRate, interval, m.SamplingRate, maxFrameSize)
		}
	}

	if err := m.emit(&result, maxSamples); err != nil {
		return TickResult{}, err
	}
	return result, nil
}

// emit drains host budgets into samples. When maxSamples clips the tick the
// cursor moves past the host that was cut off, so the next tick starts with the
// hosts that were not reached instead of the same ones every time.
func (m *AmbientModel) emit(result *TickResult, maxSamples int) error {
	if len(m.emitOrder) == 0 {
		return nil
	}
	if m.emitCursor >= len(m.emitOrder) {
		m.emitCursor = 0
	}

	startDirection := m.emitDirection
	lastDirection := startDirection
	for offset := 0; offset < len(m.emitOrder); offset++ {
		index := (m.emitCursor + offset) % len(m.emitOrder)
		ref := m.emitOrder[index]
		network := &m.Networks[ref.network]
		host := &network.Hosts[ref.host]

		for len(result.Packets) < maxSamples {
			generated := false
			for directionOffset := range ambientDirections {
				if len(result.Packets) >= maxSamples {
					break
				}
				directionIndex := (startDirection + directionOffset) % len(ambientDirections)
				direction := ambientDirections[directionIndex]
				packet, ok, err := m.takeAmbientPacket(host, network, direction)
				if err != nil {
					return err
				}
				if ok {
					result.Packets = append(result.Packets, packet)
					generated = true
					lastDirection = directionIndex
				}
			}
			if !generated {
				break
			}
		}
		if len(result.Packets) >= maxSamples {
			m.emitCursor = (index + 1) % len(m.emitOrder)
			m.emitDirection = (lastDirection + 1) % len(ambientDirections)
			return nil
		}
	}
	m.emitCursor = 0
	return nil
}

func (m *AmbientModel) takeAmbientPacket(host *AmbientHostState, network *AmbientNetworkState, direction Direction) (PacketSpec, bool, error) {
	budget := &host.IncomingBudget
	if direction == DirectionOutgoing {
		budget = &host.OutgoingBudget
	}

	protocol := m.Chooser.Next(m.RNG)
	minimum := minimumFrameLength(host.Address.Is6(), protocol)
	frameSize, ok := budget.Take(&m.Sampler, minimum)
	if !ok {
		return PacketSpec{}, false, nil
	}
	peer, err := randomPrefixAddress(network.Config.PeerPrefixes, m.RNG)
	if err != nil {
		return PacketSpec{}, false, err
	}
	return PacketSpec{
		Internal:    host.Address,
		Peer:        peer,
		Direction:   direction,
		Protocol:    protocol,
		FrameLength: frameSize,
		TCPFlags:    "ack",
	}, true, nil
}

type AttackModel struct {
	Config  RuntimeAttack
	RNG     *rand.Rand
	Sampler PacketSizeSampler
	Chooser ProtocolChooser
	Budget  SampleBudget
}

func NewAttackModel(cfg RuntimeAttack) (*AttackModel, error) {
	chooser, err := NewProtocolChooser(cfg.Common.Protocols)
	if err != nil {
		return nil, err
	}
	rng := rand.New(rand.NewSource(cfg.Common.Seed))
	return &AttackModel{
		Config:  cfg,
		RNG:     rng,
		Sampler: NewPacketSizeSampler(cfg.Common.Packet, rng),
		Chooser: chooser,
	}, nil
}

func (m *AttackModel) TotalDuration() time.Duration {
	return m.Config.RampUp + m.Config.Hold + m.Config.RampDown
}

func (m *AttackModel) RateAt(elapsed time.Duration) float64 {
	if elapsed < 0 {
		return 0
	}
	if m.Config.RampUp > 0 && elapsed < m.Config.RampUp {
		return m.Config.PeakRateBPS * smoothstep(float64(elapsed)/float64(m.Config.RampUp))
	}
	elapsed -= m.Config.RampUp
	if elapsed < m.Config.Hold {
		return m.Config.PeakRateBPS
	}
	elapsed -= m.Config.Hold
	if m.Config.RampDown > 0 && elapsed < m.Config.RampDown {
		return m.Config.PeakRateBPS * (1 - smoothstep(float64(elapsed)/float64(m.Config.RampDown)))
	}
	return 0
}

func (m *AttackModel) Tick(elapsed, interval time.Duration, maxSamples int) (TickResult, error) {
	rate := m.RateAt(elapsed)
	result := TickResult{TargetBPS: rate, TopAddress: m.Config.Victim, TopRateBPS: rate}
	m.Budget.AddRate(rate, interval, m.Config.Common.SamplingRate, m.Config.Common.Packet.MaxSize)

	for len(result.Packets) < maxSamples {
		protocol := m.Chooser.Next(m.RNG)
		minimum := minimumFrameLength(m.Config.Victim.Is6(), protocol)
		frameSize, ok := m.Budget.Take(&m.Sampler, minimum)
		if !ok {
			break
		}
		peer, err := randomPrefixAddress(m.Config.SourcePrefixes, m.RNG)
		if err != nil {
			return TickResult{}, err
		}
		result.Packets = append(result.Packets, PacketSpec{
			Internal:        m.Config.Victim,
			Peer:            peer,
			Direction:       m.Config.Direction,
			Protocol:        protocol,
			FrameLength:     frameSize,
			DestinationPort: m.Config.DestinationPort,
			TCPFlags:        m.Config.TCPFlags,
		})
	}
	return result, nil
}

func randomPrefixAddress(prefixes []netip.Prefix, rng *rand.Rand) (netip.Addr, error) {
	if len(prefixes) == 0 {
		return netip.Addr{}, fmt.Errorf("no address prefixes configured")
	}
	return randomAddress(prefixes[rng.Intn(len(prefixes))], rng)
}

func smoothstep(value float64) float64 {
	value = clamp(value, 0, 1)
	return value * value * (3 - 2*value)
}

func clamp(value, minimum, maximum float64) float64 {
	return math.Max(minimum, math.Min(maximum, value))
}

func sortedTopHosts(networks []AmbientNetworkState, count int) []AmbientHostState {
	var all []AmbientHostState
	for _, network := range networks {
		all = append(all, network.Hosts...)
	}
	sort.Slice(all, func(i, j int) bool { return all[i].LastRate > all[j].LastRate })
	if len(all) > count {
		all = all[:count]
	}
	return all
}
