package cors

import "testing"

func TestRegexOriginCasePreserved(t *testing.T) {
	c := newCors(Config{AllowOrigins: []string{`/^https://[A-Z]+\.example\.com$/`}})
	if !c.validateOrigin("https://ABC.example.com") {
		t.Error("uppercase subdomain should match [A-Z]+ pattern")
	}
	if c.validateOrigin("https://abc.example.com") {
		t.Error("lowercase subdomain should not match [A-Z]+ pattern")
	}
}

func TestInvalidRegexOriginRejectedAtValidate(t *testing.T) {
	cfg := Config{AllowOrigins: []string{`/^https://[/`}}
	if err := cfg.Validate(); err == nil {
		t.Error("invalid regex origin should fail Validate, not panic per request")
	}
}

func TestRegexOriginCaseInsensitiveFlag(t *testing.T) {
	c := newCors(Config{AllowOrigins: []string{`/^https://example\.com$/i`}})
	if !c.validateOrigin("https://EXAMPLE.COM") {
		t.Error("/i flag should make the pattern case-insensitive")
	}
}
