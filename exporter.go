package main

import (
	"bytes"
	"fmt"
	"log"
	"math/rand"
	"net"
	"time"

	"github.com/Cistern/sflow"
)

const sflowHeaderProtocolEthernet = 1

// sendErrorLogInterval throttles logging while the collector is unreachable.
const sendErrorLogInterval = 10 * time.Second

type SFlowStats struct {
	Samples               uint64
	Datagrams             uint64
	SendErrors            uint64
	EstimatedBits         uint64
	EstimatedIncomingBits uint64
	EstimatedOutgoingBits uint64
}

type SFlowExporter struct {
	connection         *net.UDPConn
	encoder            *sflow.Encoder
	samplingRate       uint32
	samplesPerDatagram int
	startTime          time.Time
	sampleSequence     uint32
	samplePool         uint32
	pending            []sflow.Sample
	rng                *rand.Rand
	stats              SFlowStats
	sendFailing        bool
	lastSendError      time.Time
	lastSendErrorLog   time.Time
	suppressedErrors   uint64
}

func NewSFlowExporter(cfg RuntimeCommon) (*SFlowExporter, error) {
	collector, err := net.ResolveUDPAddr("udp", cfg.Collector)
	if err != nil {
		return nil, err
	}
	connection, err := net.DialUDP("udp", nil, collector)
	if err != nil {
		return nil, err
	}

	return &SFlowExporter{
		connection:         connection,
		encoder:            sflow.NewEncoder(cfg.AgentIP, cfg.SubAgentID, 1),
		samplingRate:       cfg.SamplingRate,
		samplesPerDatagram: cfg.SamplesPerDatagram,
		startTime:          time.Now(),
		pending:            make([]sflow.Sample, 0, cfg.SamplesPerDatagram),
		rng:                rand.New(rand.NewSource(cfg.Seed ^ 0x5f3759df)),
	}, nil
}

func (e *SFlowExporter) Add(spec PacketSpec) error {
	header, err := buildPacketHeader(spec, e.rng)
	if err != nil {
		return err
	}

	e.sampleSequence++
	e.samplePool += e.samplingRate
	input, output := interfaceIndexes(spec.Direction)
	record := sflow.RawPacketFlow{
		Protocol:    sflowHeaderProtocolEthernet,
		FrameLength: uint32(spec.FrameLength),
		Stripped:    4,
		HeaderSize:  uint32(len(header)),
		Header:      header,
	}
	sourceIDType, sourceIDIndex := cisternSourceIDWorkaround(input)
	sample := &sflow.FlowSample{
		SequenceNum:      e.sampleSequence,
		SourceIdType:     sourceIDType,
		SourceIdIndexVal: sourceIDIndex,
		SamplingRate:     e.samplingRate,
		SamplePool:       e.samplePool,
		Drops:            0,
		Input:            input,
		Output:           output,
		Records:          []sflow.Record{record},
	}

	e.pending = append(e.pending, sample)
	e.stats.Samples++
	estimatedBits := uint64(spec.FrameLength) * uint64(e.samplingRate) * 8
	e.stats.EstimatedBits += estimatedBits
	if spec.Direction == DirectionOutgoing {
		e.stats.EstimatedOutgoingBits += estimatedBits
	} else {
		e.stats.EstimatedIncomingBits += estimatedBits
	}
	if len(e.pending) >= e.samplesPerDatagram {
		return e.Flush()
	}
	return nil
}

func (e *SFlowExporter) Flush() error {
	if len(e.pending) == 0 {
		return nil
	}

	e.encoder.Uptime = uint32(time.Since(e.startTime) / time.Millisecond)
	var payload bytes.Buffer
	if err := e.encoder.Encode(&payload, e.pending); err != nil {
		return fmt.Errorf("encode sFlow datagram: %w", err)
	}
	// A connected UDP socket surfaces an ICMP port unreachable as a write
	// error, so a collector that is down or restarting must not stop the
	// generator: drop the datagram and keep going.
	if _, err := e.connection.Write(payload.Bytes()); err != nil {
		e.stats.SendErrors++
		e.pending = e.pending[:0]
		e.noteSendError(err)
		return nil
	}
	// A single success is not a recovery: the kernel reports an ICMP error on
	// the write that follows it, so writes alternate while the collector is
	// down. Only a quiet period counts.
	if e.sendFailing && time.Since(e.lastSendError) >= sendErrorLogInterval {
		log.Printf("sFlow collector reachable again")
		e.sendFailing = false
		e.suppressedErrors = 0
	}
	e.stats.Datagrams++
	e.pending = e.pending[:0]
	return nil
}

func (e *SFlowExporter) noteSendError(err error) {
	now := time.Now()
	e.lastSendError = now
	if !e.sendFailing {
		e.sendFailing = true
		e.lastSendErrorLog = now
		e.suppressedErrors = 0
		log.Printf("warning: send sFlow datagram: %v (continuing; further errors are summarized every %s)", err, sendErrorLogInterval)
		return
	}
	e.suppressedErrors++
	if now.Sub(e.lastSendErrorLog) >= sendErrorLogInterval {
		log.Printf("warning: sFlow collector still unreachable, %d datagram(s) dropped in the last %s: %v", e.suppressedErrors, now.Sub(e.lastSendErrorLog).Truncate(time.Second), err)
		e.lastSendErrorLog = now
		e.suppressedErrors = 0
	}
}

func (e *SFlowExporter) SnapshotAndReset() SFlowStats {
	stats := e.stats
	e.stats = SFlowStats{}
	return stats
}

func (e *SFlowExporter) Close() error {
	flushErr := e.Flush()
	closeErr := e.connection.Close()
	if flushErr != nil {
		return flushErr
	}
	return closeErr
}

func interfaceIndexes(direction Direction) (uint32, uint32) {
	if direction == DirectionOutgoing {
		return 2, 1
	}
	return 1, 2
}

// cisternSourceIDWorkaround compensates for the pinned Cistern/sflow commit
// encoding SourceIdType and SourceIdIndexVal in reverse bit positions.
// Supplying a small ifIndex through SourceIdType produces the correct on-wire
// value 0x00000001/2: source_id_type=0 (ifIndex), source_id_index=1/2.
func cisternSourceIDWorkaround(ifIndex uint32) (byte, uint32) {
	return byte(ifIndex), 0
}
