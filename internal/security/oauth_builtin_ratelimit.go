package security

import "time"

func (s *BuiltinOAuthServer) isIPRateLimited(ip string) bool {
	now := s.nowFunc()
	cutoff := now.Add(-builtinRateLimitWindow)
	s.mu.Lock()
	defer s.mu.Unlock()
	kept := filterTimestampsAfter(s.failedLogins[ip], cutoff)
	if len(kept) == 0 {
		delete(s.failedLogins, ip)
		return false
	}
	s.failedLogins[ip] = kept
	return len(kept) >= builtinRateLimitMax
}

func (s *BuiltinOAuthServer) isGlobalRateLimited() bool {
	now := s.nowFunc()
	globalCutoff := now.Add(-builtinGlobalRateLimitWindow)
	s.mu.Lock()
	defer s.mu.Unlock()
	s.globalFailedLogins = filterTimestampsAfter(s.globalFailedLogins, globalCutoff)
	return len(s.globalFailedLogins) >= builtinGlobalRateLimitMax
}

func (s *BuiltinOAuthServer) isRateLimited(ip string) bool {
	return s.isGlobalRateLimited() || s.isIPRateLimited(ip)
}

// reserveLoginAttempt atomically checks the per-IP and global sliding windows and
// reserves a failure slot under s.mu before expensive password verification runs,
// eliminating concurrent TOCTOU bursts. Successful authentication clears the slot
// via clearFailedLogins.
func (s *BuiltinOAuthServer) reserveLoginAttempt(ip string) (ipLimited bool, globalLimited bool) {
	now := s.nowFunc()
	globalCutoff := now.Add(-builtinGlobalRateLimitWindow)
	cutoff := now.Add(-builtinRateLimitWindow)
	s.mu.Lock()
	defer s.mu.Unlock()

	kept := filterTimestampsAfter(s.failedLogins[ip], cutoff)
	if len(kept) == 0 {
		delete(s.failedLogins, ip)
	} else {
		s.failedLogins[ip] = kept
	}
	if len(kept) >= builtinRateLimitMax {
		return true, false
	}

	s.globalFailedLogins = filterTimestampsAfter(s.globalFailedLogins, globalCutoff)
	globalLimited = len(s.globalFailedLogins) >= builtinGlobalRateLimitMax
	if !globalLimited {
		s.globalFailedLogins = append(s.globalFailedLogins, now)
	}
	recordBoundedIPFailureLocked(s.failedLogins, ip, now, cutoff)
	return false, globalLimited
}

// verifyAdminPasswordWithGlobalLimit bounds CPU-intensive password verification (e.g. PBKDF2-SHA256)
// when the global failed-login threshold has been reached.
//
// Why: Under a rotating-IP brute-force flood (globalLimited == true), running PBKDF2 for every
// concurrent request allows unbounded CPU exhaustion even when failures return 429 afterwards.
// Serializing through a 1-slot non-blocking semaphore rejects concurrent flood attempts immediately
// with rateLimited=true without running PBKDF2, while still letting a single legitimate admin login
// verify and reset the global failure counter.
func (s *BuiltinOAuthServer) verifyAdminPasswordWithGlobalLimit(password string, globalLimited bool) (rateLimited bool, ok bool) {
	if globalLimited && s.globalVerifySem != nil {
		select {
		case s.globalVerifySem <- struct{}{}:
			defer func() { <-s.globalVerifySem }()
		default:
			return true, false
		}
	}
	fn := s.verifyPasswordFn
	if fn == nil {
		fn = verifyPassword
	}
	return false, fn(password, s.adminPassword)
}

func (s *BuiltinOAuthServer) recordFailedLogin(ip string) {
	now := s.nowFunc()
	globalCutoff := now.Add(-builtinGlobalRateLimitWindow)
	cutoff := now.Add(-builtinRateLimitWindow)
	s.mu.Lock()
	defer s.mu.Unlock()
	s.globalFailedLogins = filterTimestampsAfter(s.globalFailedLogins, globalCutoff)
	if len(s.globalFailedLogins) < builtinGlobalRateLimitMax {
		s.globalFailedLogins = append(s.globalFailedLogins, now)
	}
	recordBoundedIPFailureLocked(s.failedLogins, ip, now, cutoff)
}

func (s *BuiltinOAuthServer) clearFailedLogins(ip string) {
	s.mu.Lock()
	delete(s.failedLogins, ip)
	// A legitimate successful authentication must immediately reset any residual
	// distributed global failure count instead of leaving an admin blackout in place.
	s.globalFailedLogins = nil
	s.mu.Unlock()
}

// reserveTokenAttempt atomically checks the per-IP token rate limit and reserves a
// failure slot under s.mu before client/token verification runs.
func (s *BuiltinOAuthServer) reserveTokenAttempt(ip string) bool {
	now := s.nowFunc()
	cutoff := now.Add(-builtinRateLimitWindow)
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.failedTokenReqs == nil {
		s.failedTokenReqs = make(map[string][]time.Time)
	}
	kept := filterTimestampsAfter(s.failedTokenReqs[ip], cutoff)
	if len(kept) == 0 {
		delete(s.failedTokenReqs, ip)
	} else {
		s.failedTokenReqs[ip] = kept
	}
	if len(kept) >= builtinTokenRateLimitMax {
		return true
	}
	recordBoundedIPFailureLocked(s.failedTokenReqs, ip, now, cutoff)
	return false
}

func (s *BuiltinOAuthServer) clearFailedTokenReqs(ip string) {
	s.mu.Lock()
	delete(s.failedTokenReqs, ip)
	s.mu.Unlock()
}

func recordBoundedIPFailureLocked(buckets map[string][]time.Time, ip string, now, cutoff time.Time) {
	if _, exists := buckets[ip]; !exists && len(buckets) >= builtinMaxRateLimitIPs {
		pruneBucketsLocked(buckets, cutoff)
		if len(buckets) >= builtinMaxRateLimitIPs {
			evictOldestBucketLocked(buckets)
		}
	}
	kept := filterTimestampsAfter(buckets[ip], cutoff)
	buckets[ip] = append(kept, now)
}

func pruneBucketsLocked(buckets map[string][]time.Time, cutoff time.Time) {
	for ip, list := range buckets {
		kept := filterTimestampsAfter(list, cutoff)
		if len(kept) == 0 {
			delete(buckets, ip)
		} else {
			buckets[ip] = kept
		}
	}
}

func evictOldestBucketLocked(buckets map[string][]time.Time) {
	var oldestIP string
	var oldestTime time.Time
	first := true
	for ip, list := range buckets {
		var latest time.Time
		if len(list) > 0 {
			latest = list[len(list)-1]
		}
		if first || latest.Before(oldestTime) {
			oldestIP = ip
			oldestTime = latest
			first = false
		}
	}
	if !first {
		delete(buckets, oldestIP)
	}
}

func filterTimestampsAfter(list []time.Time, cutoff time.Time) []time.Time {
	if len(list) == 0 {
		return nil
	}
	out := list[:0]
	for _, ts := range list {
		if ts.After(cutoff) {
			out = append(out, ts)
		}
	}
	return out
}
