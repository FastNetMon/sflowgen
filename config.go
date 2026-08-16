package main

import (
	"bytes"
	"errors"
	"fmt"
	"math"
	"net"
	"net/netip"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"

	"go.yaml.in/yaml/v3"
)

// Fields whose zero value is a meaningful setting are pointers, so an explicit
// 0 in the YAML is distinguishable from an omitted key.
type ExporterConfig struct {
	Collector          string  `yaml:"collector"`
	AgentIP            string  `yaml:"agent_ip"`
	SubAgentID         *uint32 `yaml:"sub_agent_id"`
	SamplingRate       uint32  `yaml:"sampling_rate"`
	Tick               string  `yaml:"tick"`
	SamplesPerDatagram int     `yaml:"samples_per_datagram"`
	Seed               *int64  `yaml:"seed"`
}

type PacketConfig struct {
	MeanSize int      `yaml:"mean_size"`
	StdDev   *float64 `yaml:"stddev"`
	MinSize  int      `yaml:"min_size"`
	MaxSize  int      `yaml:"max_size"`
}

// RuntimePacket is PacketConfig with defaults resolved.
type RuntimePacket struct {
	MeanSize int
	StdDev   float64
	MinSize  int
	MaxSize  int
}

type ProtocolMix struct {
	TCP  float64 `yaml:"tcp"`
	UDP  float64 `yaml:"udp"`
	ICMP float64 `yaml:"icmp"`
}

type AmbientNetworkConfig struct {
	CIDR          string   `yaml:"cidr"`
	IncomingShare float64  `yaml:"incoming_share"`
	OutgoingShare float64  `yaml:"outgoing_share"`
	Rate          string   `yaml:"rate"`
	Hosts         int      `yaml:"hosts"`
	Zipf          *float64 `yaml:"zipf"`
	TotalNoise    *float64 `yaml:"total_noise"`
	HostNoise     *float64 `yaml:"host_noise"`
	Correlation   *float64 `yaml:"correlation"`
	PeerNetworks  []string `yaml:"peer_networks"`
}

type AmbientConfig struct {
	Exporter          ExporterConfig         `yaml:"exporter"`
	Packet            PacketConfig           `yaml:"packet"`
	Protocols         ProtocolMix            `yaml:"protocols"`
	Networks          []AmbientNetworkConfig `yaml:"networks"`
	LogInterval       string                 `yaml:"log_interval"`
	Duration          string                 `yaml:"duration"`
	MaxSamplesPerTick int                    `yaml:"max_samples_per_tick"`
}

type AttackConfig struct {
	Exporter          ExporterConfig `yaml:"exporter"`
	Packet            PacketConfig   `yaml:"packet"`
	Protocols         ProtocolMix    `yaml:"protocols"`
	Victim            string         `yaml:"victim"`
	Direction         string         `yaml:"direction"`
	PeakRate          string         `yaml:"peak_rate"`
	RampUp            string         `yaml:"ramp_up"`
	Hold              string         `yaml:"hold"`
	RampDown          string         `yaml:"ramp_down"`
	SourceNetworks    []string       `yaml:"source_networks"`
	DestinationPort   uint16         `yaml:"destination_port"`
	TCPFlags          string         `yaml:"tcp_flags"`
	LogInterval       string         `yaml:"log_interval"`
	MaxSamplesPerTick int            `yaml:"max_samples_per_tick"`
}

type RuntimeCommon struct {
	Collector          string
	AgentIP            net.IP
	SubAgentID         uint32
	SamplingRate       uint32
	Tick               time.Duration
	SamplesPerDatagram int
	Seed               int64
	Packet             RuntimePacket
	Protocols          ProtocolMix
	LogInterval        time.Duration
	MaxSamplesPerTick  int
}

type RuntimeAmbientNetwork struct {
	Prefix        netip.Prefix
	IncomingShare float64
	OutgoingShare float64
	RateBPS       float64
	Hosts         int
	Zipf          float64
	TotalNoise    float64
	HostNoise     float64
	Correlation   float64
	PeerPrefixes  []netip.Prefix
}

type RuntimeAmbient struct {
	Common   RuntimeCommon
	Networks []RuntimeAmbientNetwork
	Duration time.Duration
}

type RuntimeAttack struct {
	Common          RuntimeCommon
	Victim          netip.Addr
	Direction       Direction
	PeakRateBPS     float64
	RampUp          time.Duration
	Hold            time.Duration
	RampDown        time.Duration
	SourcePrefixes  []netip.Prefix
	DestinationPort uint16
	TCPFlags        string
}

type Direction string

const (
	DirectionIncoming Direction = "incoming"
	DirectionOutgoing Direction = "outgoing"
)

func loadAmbientConfig(path string) (RuntimeAmbient, error) {
	var raw AmbientConfig
	if err := decodeYAMLFile(path, &raw); err != nil {
		return RuntimeAmbient{}, err
	}

	applyCommonDefaults(&raw.Exporter, &raw.Packet, &raw.Protocols, &raw.LogInterval, &raw.MaxSamplesPerTick, 0)
	common, err := validateCommon(raw.Exporter, raw.Packet, raw.Protocols, raw.LogInterval, raw.MaxSamplesPerTick)
	if err != nil {
		return RuntimeAmbient{}, err
	}
	if len(raw.Networks) == 0 {
		return RuntimeAmbient{}, errors.New("at least one ambient network is required")
	}

	runtimeCfg := RuntimeAmbient{Common: common}
	if strings.TrimSpace(raw.Duration) != "" {
		runtimeCfg.Duration, err = time.ParseDuration(raw.Duration)
		if err != nil || runtimeCfg.Duration < 0 {
			return RuntimeAmbient{}, fmt.Errorf("invalid ambient duration %q", raw.Duration)
		}
	}

	for i, n := range raw.Networks {
		if n.Hosts == 0 {
			n.Hosts = 128
		}
		// 0 is a valid setting here: uniform weights, no noise, no correlation.
		zipf := valueOr(n.Zipf, 1.10)
		totalNoise := valueOr(n.TotalNoise, 0.015)
		hostNoise := valueOr(n.HostNoise, 0.25)
		correlation := valueOr(n.Correlation, 0.98)

		prefix, err := netip.ParsePrefix(n.CIDR)
		if err != nil {
			return RuntimeAmbient{}, fmt.Errorf("networks[%d].cidr: %w", i, err)
		}
		prefix = prefix.Masked()
		incomingShare, outgoingShare, err := parseAmbientShares(n.IncomingShare, n.OutgoingShare)
		if err != nil {
			return RuntimeAmbient{}, fmt.Errorf("networks[%d]: %w", i, err)
		}
		rate, err := parseBitRate(n.Rate)
		if err != nil || rate <= 0 {
			return RuntimeAmbient{}, fmt.Errorf("networks[%d].rate: invalid value %q", i, n.Rate)
		}
		if n.Hosts < 1 || n.Hosts > 65536 {
			return RuntimeAmbient{}, fmt.Errorf("networks[%d].hosts must be between 1 and 65536", i)
		}
		if zipf < 0 {
			return RuntimeAmbient{}, fmt.Errorf("networks[%d].zipf must be non-negative", i)
		}
		if totalNoise < 0 || hostNoise < 0 {
			return RuntimeAmbient{}, fmt.Errorf("networks[%d] noise values must be non-negative", i)
		}
		if correlation < 0 || correlation >= 1 {
			return RuntimeAmbient{}, fmt.Errorf("networks[%d].correlation must be in [0, 1)", i)
		}

		peers, err := parsePeerPrefixes(n.PeerNetworks, prefix.Addr().Is6())
		if err != nil {
			return RuntimeAmbient{}, fmt.Errorf("networks[%d].peer_networks: %w", i, err)
		}

		runtimeCfg.Networks = append(runtimeCfg.Networks, RuntimeAmbientNetwork{
			Prefix:        prefix,
			IncomingShare: incomingShare,
			OutgoingShare: outgoingShare,
			RateBPS:       rate,
			Hosts:         n.Hosts,
			Zipf:          zipf,
			TotalNoise:    totalNoise,
			HostNoise:     hostNoise,
			Correlation:   correlation,
			PeerPrefixes:  peers,
		})
	}

	return runtimeCfg, nil
}

func loadAttackConfig(path string) (RuntimeAttack, error) {
	var raw AttackConfig
	if err := decodeYAMLFile(path, &raw); err != nil {
		return RuntimeAttack{}, err
	}

	applyCommonDefaults(&raw.Exporter, &raw.Packet, &raw.Protocols, &raw.LogInterval, &raw.MaxSamplesPerTick, 1)
	common, err := validateCommon(raw.Exporter, raw.Packet, raw.Protocols, raw.LogInterval, raw.MaxSamplesPerTick)
	if err != nil {
		return RuntimeAttack{}, err
	}
	victim, err := netip.ParseAddr(raw.Victim)
	if err != nil {
		return RuntimeAttack{}, fmt.Errorf("victim: %w", err)
	}
	if raw.Direction == "" {
		raw.Direction = string(DirectionIncoming)
	}
	direction, err := parseDirection(raw.Direction)
	if err != nil {
		return RuntimeAttack{}, err
	}
	peakRate, err := parseBitRate(raw.PeakRate)
	if err != nil || peakRate <= 0 {
		return RuntimeAttack{}, fmt.Errorf("invalid peak_rate %q", raw.PeakRate)
	}

	rampUp, err := parseRequiredDuration("ramp_up", raw.RampUp, true)
	if err != nil {
		return RuntimeAttack{}, err
	}
	hold, err := parseRequiredDuration("hold", raw.Hold, false)
	if err != nil {
		return RuntimeAttack{}, err
	}
	rampDown, err := parseRequiredDuration("ramp_down", raw.RampDown, true)
	if err != nil {
		return RuntimeAttack{}, err
	}

	sources, err := parsePeerPrefixes(raw.SourceNetworks, victim.Is6())
	if err != nil {
		return RuntimeAttack{}, fmt.Errorf("source_networks: %w", err)
	}
	if raw.TCPFlags == "" {
		raw.TCPFlags = "syn"
	}
	switch strings.ToLower(raw.TCPFlags) {
	case "syn", "ack", "syn-ack":
	default:
		return RuntimeAttack{}, fmt.Errorf("tcp_flags must be syn, ack, or syn-ack")
	}

	return RuntimeAttack{
		Common:          common,
		Victim:          victim,
		Direction:       direction,
		PeakRateBPS:     peakRate,
		RampUp:          rampUp,
		Hold:            hold,
		RampDown:        rampDown,
		SourcePrefixes:  sources,
		DestinationPort: raw.DestinationPort,
		TCPFlags:        strings.ToLower(raw.TCPFlags),
	}, nil
}

func decodeYAMLFile(path string, out any) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	decoder := yaml.NewDecoder(bytes.NewReader(data))
	decoder.KnownFields(true)
	if err := decoder.Decode(out); err != nil {
		return fmt.Errorf("decode %s: %w", path, err)
	}
	return nil
}

func applyCommonDefaults(exporter *ExporterConfig, packet *PacketConfig, protocols *ProtocolMix, logInterval *string, maxSamples *int, defaultSubAgent uint32) {
	if exporter.Collector == "" {
		exporter.Collector = "127.0.0.1:6343"
	}
	if exporter.AgentIP == "" {
		exporter.AgentIP = "192.0.2.10"
	}
	if exporter.SubAgentID == nil {
		exporter.SubAgentID = &defaultSubAgent
	}
	if exporter.SamplingRate == 0 {
		exporter.SamplingRate = 4096
	}
	if exporter.Tick == "" {
		exporter.Tick = "100ms"
	}
	if exporter.SamplesPerDatagram == 0 {
		exporter.SamplesPerDatagram = 8
	}
	if exporter.Seed == nil {
		exporter.Seed = ptr(int64(1))
	}
	if packet.MeanSize == 0 {
		packet.MeanSize = 900
	}
	if packet.StdDev == nil {
		packet.StdDev = ptr(220.0)
	}
	if packet.MinSize == 0 {
		packet.MinSize = 64
	}
	if packet.MaxSize == 0 {
		packet.MaxSize = 1518
	}
	if protocols.TCP == 0 && protocols.UDP == 0 && protocols.ICMP == 0 {
		protocols.TCP = 0.65
		protocols.UDP = 0.30
		protocols.ICMP = 0.05
	}
	if *logInterval == "" {
		*logInterval = "1s"
	}
	if *maxSamples == 0 {
		*maxSamples = 100000
	}
}

func validateCommon(exporter ExporterConfig, packet PacketConfig, protocols ProtocolMix, logInterval string, maxSamples int) (RuntimeCommon, error) {
	agentIP := net.ParseIP(exporter.AgentIP)
	if agentIP == nil {
		return RuntimeCommon{}, fmt.Errorf("invalid exporter.agent_ip %q", exporter.AgentIP)
	}
	if _, err := net.ResolveUDPAddr("udp", exporter.Collector); err != nil {
		return RuntimeCommon{}, fmt.Errorf("invalid exporter.collector: %w", err)
	}
	tick, err := time.ParseDuration(exporter.Tick)
	if err != nil || tick <= 0 {
		return RuntimeCommon{}, fmt.Errorf("invalid exporter.tick %q", exporter.Tick)
	}
	if tick > time.Second {
		return RuntimeCommon{}, errors.New("exporter.tick should not exceed 1s")
	}
	if exporter.SamplingRate == 0 {
		return RuntimeCommon{}, errors.New("exporter.sampling_rate must be non-zero")
	}
	if exporter.SamplesPerDatagram < 1 || exporter.SamplesPerDatagram > 16 {
		return RuntimeCommon{}, errors.New("exporter.samples_per_datagram must be between 1 and 16")
	}
	if packet.MinSize < 64 || packet.MaxSize < 78 || packet.MaxSize > 9216 || packet.MinSize > packet.MaxSize {
		return RuntimeCommon{}, errors.New("packet sizes must satisfy 64 <= min_size <= max_size <= 9216 and max_size >= 78 for IPv6")
	}
	if packet.MeanSize < packet.MinSize || packet.MeanSize > packet.MaxSize || *packet.StdDev < 0 {
		return RuntimeCommon{}, errors.New("packet.mean_size/stddev are inconsistent with min_size/max_size")
	}
	if _, err := protocols.normalized(); err != nil {
		return RuntimeCommon{}, err
	}
	logEvery, err := time.ParseDuration(logInterval)
	if err != nil || logEvery <= 0 {
		return RuntimeCommon{}, fmt.Errorf("invalid log_interval %q", logInterval)
	}
	if maxSamples < 1 {
		return RuntimeCommon{}, errors.New("max_samples_per_tick must be positive")
	}

	return RuntimeCommon{
		Collector:          exporter.Collector,
		AgentIP:            agentIP,
		SubAgentID:         *exporter.SubAgentID,
		SamplingRate:       exporter.SamplingRate,
		Tick:               tick,
		SamplesPerDatagram: exporter.SamplesPerDatagram,
		Seed:               *exporter.Seed,
		Packet: RuntimePacket{
			MeanSize: packet.MeanSize,
			StdDev:   *packet.StdDev,
			MinSize:  packet.MinSize,
			MaxSize:  packet.MaxSize,
		},
		Protocols:         protocols,
		LogInterval:       logEvery,
		MaxSamplesPerTick: maxSamples,
	}, nil
}

func ptr[T any](value T) *T {
	return &value
}

func valueOr[T any](value *T, fallback T) T {
	if value == nil {
		return fallback
	}
	return *value
}

func (p ProtocolMix) normalized() (ProtocolMix, error) {
	if p.TCP < 0 || p.UDP < 0 || p.ICMP < 0 {
		return ProtocolMix{}, errors.New("protocol weights cannot be negative")
	}
	total := p.TCP + p.UDP + p.ICMP
	if total <= 0 || math.IsNaN(total) || math.IsInf(total, 0) {
		return ProtocolMix{}, errors.New("at least one protocol weight must be positive")
	}
	return ProtocolMix{TCP: p.TCP / total, UDP: p.UDP / total, ICMP: p.ICMP / total}, nil
}

func parseAmbientShares(incomingShare, outgoingShare float64) (float64, float64, error) {
	if incomingShare < 0 || outgoingShare < 0 || math.IsNaN(incomingShare) || math.IsNaN(outgoingShare) || math.IsInf(incomingShare, 0) || math.IsInf(outgoingShare, 0) {
		return 0, 0, errors.New("incoming_share and outgoing_share must be finite and non-negative")
	}

	total := incomingShare + outgoingShare
	if total <= 0 {
		return 0, 0, errors.New("at least one of incoming_share or outgoing_share must be positive")
	}
	return incomingShare / total, outgoingShare / total, nil
}

func parseDirection(value string) (Direction, error) {
	switch Direction(strings.ToLower(strings.TrimSpace(value))) {
	case DirectionIncoming:
		return DirectionIncoming, nil
	case DirectionOutgoing:
		return DirectionOutgoing, nil
	default:
		return "", fmt.Errorf("direction must be incoming or outgoing")
	}
}

func parseRequiredDuration(name, value string, allowZero bool) (time.Duration, error) {
	if strings.TrimSpace(value) == "" {
		if allowZero {
			return 0, nil
		}
		return 0, fmt.Errorf("%s is required", name)
	}
	duration, err := time.ParseDuration(value)
	if err != nil || duration < 0 || (!allowZero && duration == 0) {
		return 0, fmt.Errorf("invalid %s %q", name, value)
	}
	return duration, nil
}

var bitRatePattern = regexp.MustCompile(`(?i)^([0-9]+(?:\.[0-9]+)?)([kmgt]?)(?:bps|bit/s|bits/s|bit)?$`)

func parseBitRate(value string) (float64, error) {
	clean := strings.ReplaceAll(strings.TrimSpace(value), " ", "")
	matches := bitRatePattern.FindStringSubmatch(clean)
	if matches == nil {
		return 0, fmt.Errorf("invalid bit rate %q", value)
	}
	number, err := strconv.ParseFloat(matches[1], 64)
	if err != nil {
		return 0, err
	}
	multiplier := 1.0
	switch strings.ToLower(matches[2]) {
	case "k":
		multiplier = 1e3
	case "m":
		multiplier = 1e6
	case "g":
		multiplier = 1e9
	case "t":
		multiplier = 1e12
	}
	return number * multiplier, nil
}

func parsePeerPrefixes(values []string, ipv6 bool) ([]netip.Prefix, error) {
	if len(values) == 0 {
		if ipv6 {
			values = []string{"2001:db8:ffff::/48"}
		} else {
			values = []string{"198.18.0.0/15"}
		}
	}
	prefixes := make([]netip.Prefix, 0, len(values))
	for _, value := range values {
		prefix, err := netip.ParsePrefix(value)
		if err != nil {
			return nil, err
		}
		prefix = prefix.Masked()
		if prefix.Addr().Is6() != ipv6 {
			return nil, fmt.Errorf("address family mismatch for %s", value)
		}
		prefixes = append(prefixes, prefix)
	}
	return prefixes, nil
}
