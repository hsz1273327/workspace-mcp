package task

import (
	"strings"
	"time"
)

// NotificationPolicy controls which finished background tasks emit completion
// notifications when no per-task notify override is supplied.
type NotificationPolicy struct {
	// AlwaysNotifyKinds lists background task kinds (e.g. "review", "subagent")
	// that always emit completion notifications regardless of runtime duration.
	AlwaysNotifyKinds []string
	// MinBGDuration is the minimum runtime duration required for non-always-notify
	// background tasks (such as "shell", "clone", "git", "devcontainer", "external")
	// to emit a completion notification. Zero or negative disables duration filtering.
	MinBGDuration time.Duration
}

// StartBGOptions holds optional per-task settings for StartBGWithOptions.
type StartBGOptions struct {
	// Notify optionally overrides server-level notification filtering for this task:
	// nil uses the configured NotificationPolicy, true forces notification dispatch,
	// and false suppresses completion notifications.
	Notify *bool
}

type compiledNotificationPolicy struct {
	alwaysNotifyKinds map[BGTaskKind]struct{}
	minBGDuration     time.Duration
}

func compileNotificationPolicy(p NotificationPolicy) compiledNotificationPolicy {
	kinds := make(map[BGTaskKind]struct{}, len(p.AlwaysNotifyKinds))
	for _, raw := range p.AlwaysNotifyKinds {
		//Why: Config validation accepts case-insensitive always_notify_kinds entries,
		// so normalize to lowercase here to match runtime BGTaskKind constants.
		if k := BGTaskKind(strings.ToLower(strings.TrimSpace(raw))); k != "" {
			kinds[k] = struct{}{}
		}
	}
	minDur := p.MinBGDuration
	if minDur < 0 {
		minDur = 0
	}
	return compiledNotificationPolicy{
		alwaysNotifyKinds: kinds,
		minBGDuration:     minDur,
	}
}

func (p compiledNotificationPolicy) shouldNotify(kind BGTaskKind, duration time.Duration, override *bool) bool {
	if override != nil {
		return *override
	}
	if normalized := BGTaskKind(strings.ToLower(strings.TrimSpace(string(kind)))); normalized != "" {
		if _, ok := p.alwaysNotifyKinds[normalized]; ok {
			return true
		}
	}
	if p.minBGDuration <= 0 {
		return true
	}
	return duration >= p.minBGDuration
}

func cloneBoolPtr(v *bool) *bool {
	if v == nil {
		return nil
	}
	b := *v
	return &b
}
