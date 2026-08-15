package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestParseBitRate(t *testing.T) {
	tests := map[string]float64{
		"1000":     1000,
		"10Kbps":   10e3,
		"250Mbps":  250e6,
		"1.5Gbps":  1.5e9,
		"2 Tbit/s": 2e12,
	}
	for input, expected := range tests {
		actual, err := parseBitRate(input)
		if err != nil {
			t.Fatalf("parseBitRate(%q): %v", input, err)
		}
		if actual != expected {
			t.Fatalf("parseBitRate(%q)=%f, expected %f", input, actual, expected)
		}
	}
}

func TestParseAmbientShares(t *testing.T) {
	incoming, outgoing, err := parseAmbientShares(3, 1)
	if err != nil {
		t.Fatal(err)
	}
	if incoming != 0.75 || outgoing != 0.25 {
		t.Fatalf("shares=%f/%f, expected 0.75/0.25", incoming, outgoing)
	}

	if _, _, err := parseAmbientShares(0, 0); err == nil {
		t.Fatal("expected zero shares to be rejected")
	}
}

func TestExplicitZeroValuesAreHonoured(t *testing.T) {
	path := filepath.Join(t.TempDir(), "ambient.yaml")
	body := `exporter:
  seed: 0
  sub_agent_id: 0
packet:
  stddev: 0
networks:
  - cidr: "10.0.0.0/24"
    incoming_share: 1
    outgoing_share: 0
    rate: "100Mbps"
    zipf: 0
    total_noise: 0
    host_noise: 0
    correlation: 0
`
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := loadAmbientConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Common.Seed != 0 || cfg.Common.Packet.StdDev != 0 {
		t.Fatalf("seed=%d stddev=%f, expected both 0", cfg.Common.Seed, cfg.Common.Packet.StdDev)
	}
	network := cfg.Networks[0]
	if network.Zipf != 0 || network.TotalNoise != 0 || network.HostNoise != 0 || network.Correlation != 0 {
		t.Fatalf("zipf=%f total_noise=%f host_noise=%f correlation=%f, expected all 0",
			network.Zipf, network.TotalNoise, network.HostNoise, network.Correlation)
	}
}

func TestOmittedValuesUseDefaults(t *testing.T) {
	path := filepath.Join(t.TempDir(), "ambient.yaml")
	body := `networks:
  - cidr: "10.0.0.0/24"
    incoming_share: 1
    outgoing_share: 0
    rate: "100Mbps"
`
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := loadAmbientConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Common.Seed != 1 || cfg.Common.Packet.StdDev != 220 {
		t.Fatalf("seed=%d stddev=%f, expected 1/220", cfg.Common.Seed, cfg.Common.Packet.StdDev)
	}
	network := cfg.Networks[0]
	if network.Zipf != 1.10 || network.TotalNoise != 0.015 || network.HostNoise != 0.25 || network.Correlation != 0.98 {
		t.Fatalf("defaults not applied: %+v", network)
	}
}
