package main

import (
	"testing"
	"time"
)

func TestAttackPhase(t *testing.T) {
	cfg := RuntimeAttack{RampUp: 10 * time.Second, Hold: 20 * time.Second, RampDown: 10 * time.Second}
	checks := map[time.Duration]string{
		0:                "ramp-up",
		15 * time.Second: "hold",
		35 * time.Second: "ramp-down",
		40 * time.Second: "done",
	}
	for at, want := range checks {
		if got := attackPhase(at, cfg); got != want {
			t.Fatalf("attackPhase(%s)=%s, expected %s", at, got, want)
		}
	}

	// Without a ramp-down phase the attack is done once the hold ends.
	if got := attackPhase(1500*time.Millisecond, RuntimeAttack{Hold: time.Second}); got != "done" {
		t.Fatalf("attackPhase without ramp_down=%s, expected done", got)
	}
}
