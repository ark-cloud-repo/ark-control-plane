package consoleproxy

import (
	"crypto/tls"
	"net/http/httptest"
	"testing"
)

func TestCheckOriginAllowsSameHostAndRejectsUntrustedForwardedHost(t *testing.T) {
	p := NewProxyWithOrigins(nil, nil, nil, nil)

	cases := []struct {
		name   string
		host   string
		xfh    string
		origin string
		useTLS bool
		want   bool
	}{
		{name: "empty origin", host: "192.168.200.72:30443", origin: "", useTLS: true, want: true},
		{name: "same host nodeport", host: "192.168.200.72:30443", origin: "https://192.168.200.72:30443", useTLS: true, want: true},
		{name: "untrusted forwarded host rejected", host: "192.168.200.72", xfh: "192.168.200.72:30443", origin: "https://192.168.200.72:30443", useTLS: true, want: false},
		{name: "spoofed forwarded host rejected", host: "192.168.200.72", xfh: "evil.example:30443", origin: "https://evil.example:30443", useTLS: true, want: false},
		{name: "http origin rejected on tls request", host: "192.168.200.72:30443", origin: "http://192.168.200.72:30443", useTLS: true, want: false},
		{name: "http origin allowed on plaintext request", host: "127.0.0.1:8080", origin: "http://127.0.0.1:8080", useTLS: false, want: true},
		{name: "case insensitive match", host: "ARK.Example.Local:30443", origin: "https://ark.example.local:30443", useTLS: true, want: true},
		{name: "different port rejected", host: "192.168.200.72:30443", origin: "https://192.168.200.72:8443", useTLS: true, want: false},
		{name: "cross origin rejected", host: "192.168.200.72:30443", origin: "https://evil.example.com", useTLS: true, want: false},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			scheme := "http://"
			if tc.useTLS {
				scheme = "https://"
			}
			req := httptest.NewRequest("GET", scheme+tc.host+"/ws/console", nil)
			req.Host = tc.host
			if !tc.useTLS {
				req.TLS = nil
			} else if req.TLS == nil {
				req.TLS = &tls.ConnectionState{}
			}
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
