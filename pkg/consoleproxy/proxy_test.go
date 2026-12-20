package consoleproxy

import (
	"net/http/httptest"
	"testing"
)

func TestCheckOriginAllowsSameHostAndForwardedHost(t *testing.T) {
	p := NewProxyWithOrigins(nil, nil, nil, nil)

	cases := []struct {
		name   string
		host   string
		xfh    string
		origin string
		want   bool
	}{
		{name: "empty origin", host: "192.168.200.72:30443", origin: "", want: true},
		{name: "same host nodeport", host: "192.168.200.72:30443", origin: "https://192.168.200.72:30443", want: true},
		{name: "forwarded host match same hostname stripped port", host: "192.168.200.72", xfh: "192.168.200.72:30443, proxy.local", origin: "https://192.168.200.72:30443", want: true},
		{name: "spoofed forwarded host rejected", host: "192.168.200.72", xfh: "evil.example:30443", origin: "https://evil.example:30443", want: false},
		{name: "case insensitive match", host: "ARK.Example.Local:30443", origin: "https://ark.example.local:30443", want: true},
		{name: "different port rejected", host: "192.168.200.72:30443", origin: "https://192.168.200.72:8443", want: false},
		{name: "cross origin rejected", host: "192.168.200.72:30443", origin: "https://evil.example.com", want: false},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest("GET", "https://"+tc.host+"/ws/console", nil)
			req.Host = tc.host
			if tc.xfh != "" {
				req.Header.Set("X-Forwarded-Host", tc.xfh)
			}
			if tc.origin != "" {
				req.Header.Set("Origin", tc.origin)
			}
			if got := p.checkOrigin(req); got != tc.want {
				t.Fatalf("checkOrigin() = %v, want %v", got, tc.want)
			}
		})
	}
}
