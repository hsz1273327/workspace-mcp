//go:build !linux

package security

import (
	"context"
	"testing"
)

func TestPrepareLandlockCommand_NonLinuxFailClosed(t *testing.T) {
	cases := []struct {
		name string
		req  LandlockCommandRequest
	}{
		{
			name: "default_landlock",
			req:  LandlockCommandRequest{Command: "sh", Args: []string{"-c", "true"}},
		},
		{
			name: "explicit_landlock",
			req:  LandlockCommandRequest{Config: SandboxConfig{Mode: SandboxLandlock}, Command: "sh"},
		},
		{
			name: "auto_with_block_tcp",
			req:  LandlockCommandRequest{Config: SandboxConfig{Mode: SandboxAuto, BlockTCPConnect: true}, Command: "sh"},
		},
		{
			name: "auto_with_read_only",
			req:  LandlockCommandRequest{Config: SandboxConfig{Mode: SandboxAuto}, ReadOnlyRepo: true, Command: "sh"},
		},
		{
			name: "off_with_disallow_rw_exec",
			req:  LandlockCommandRequest{Config: SandboxConfig{Mode: SandboxOff}, DisallowRWExec: true, Command: "sh"},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := PrepareLandlockCommand(context.Background(), tc.req); err == nil {
				t.Fatalf("expected non-Linux PrepareLandlockCommand to fail closed for %s", tc.name)
			}
		})
	}
}
