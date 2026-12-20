//go:build linux

package security

import (
	"context"
	"testing"
)

func TestPrepareLandlockCommandLinuxHardConfinementFailClosedInOffMode(t *testing.T) {
	cases := []struct {
		name string
		req  LandlockCommandRequest
	}{
		{
			name: "off_with_block_tcp",
			req: LandlockCommandRequest{
				Config:  SandboxConfig{Mode: SandboxOff, BlockTCPConnect: true},
				Command: "sh",
				Args:    []string{"-c", "true"},
			},
		},
		{
			name: "off_with_read_only_repo",
			req: LandlockCommandRequest{
				Config:       SandboxConfig{Mode: SandboxOff},
				ReadOnlyRepo: true,
				Command:      "sh",
				Args:         []string{"-c", "true"},
			},
		},
		{
			name: "off_with_disallow_rw_exec",
			req: LandlockCommandRequest{
				Config:         SandboxConfig{Mode: SandboxOff},
				DisallowRWExec: true,
				Command:        "sh",
				Args:           []string{"-c", "true"},
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cmd, err := PrepareLandlockCommand(context.Background(), tc.req)
			if err == nil {
				t.Fatalf("expected fail-closed error for %s, got cmd=%v", tc.name, cmd)
			}
		})
	}
}
