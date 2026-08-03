package main

import "testing"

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
