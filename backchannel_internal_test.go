package oidc

import (
	"testing"
	"time"
)

func TestTheReplayTTLLastsUntilTheTokenExpires(t *testing.T) {
	now := time.Unix(10_000, 0)
	for name, test := range map[string]struct {
		configured time.Duration
		skew       time.Duration
		exp        float64
		want       time.Duration
	}{
		"until exp, plus a minute": {exp: 10_120, want: 3 * time.Minute},
		"plus the clock skew":      {exp: 10_120, skew: 30 * time.Second, want: 3*time.Minute + 30*time.Second},
		"at least a minute":        {exp: 9_000, want: time.Minute},
		"as configured":            {configured: 15 * time.Minute, exp: 10_120, want: 15 * time.Minute},
		"off when negative":        {configured: -1, exp: 10_120, want: -1},
	} {
		issuer := &Issuer{config: ProviderConfig{LogoutTokenReplayTTL: test.configured, ClockSkew: test.skew}}
		if got := issuer.replayTTL(map[string]any{"exp": test.exp}, now); got != test.want {
			t.Errorf("%s: the TTL is %v, not %v", name, got, test.want)
		}
	}
}
