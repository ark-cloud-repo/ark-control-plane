package k8s

import (
	"context"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"strings"
	"sync"

	"github.com/ark-cloud-os/ark-control-plane/pkg/auth"
	"github.com/ark-cloud-os/ark-control-plane/pkg/consoleproxy"
	arkv1 "github.com/ark-cloud-os/ark-proto/gen/go/ark/v1"
	"github.com/gorilla/websocket"
	"k8s.io/client-go/rest"
)

type SubresourceDialer struct {
	config *rest.Config
}

func NewSubresourceDialer(cfg *rest.Config) *SubresourceDialer {
	return &SubresourceDialer{config: cfg}
}

func SubresourcePath(claims *consoleproxy.TicketClaims) (string, url.Values, error) {
	if claims == nil {
		return "", nil, errors.New("ticket claims are required")
	}
	ns := strings.TrimSpace(claims.TenantID)
	if ns == "" {
		ns = "default"
	}
	name := strings.TrimSpace(claims.WorkloadID)
	if name == "" {
		return "", nil, errors.New("workload_id is required")
	}

	q := url.Values{}
	switch claims.Kind {
	case arkv1.ConsoleKind_CONSOLE_KIND_VNC:
		return fmt.Sprintf("/apis/subresources.kubevirt.io/v1/namespaces/%s/virtualmachineinstances/%s/vnc",
			url.PathEscape(ns), url.PathEscape(name)), q, nil
	case arkv1.ConsoleKind_CONSOLE_KIND_SERIAL:
		return fmt.Sprintf("/apis/subresources.kubevirt.io/v1/namespaces/%s/virtualmachineinstances/%s/console",
			url.PathEscape(ns), url.PathEscape(name)), q, nil
	case arkv1.ConsoleKind_CONSOLE_KIND_POD_EXEC:
		q.Set("stdin", "true")
		q.Set("stdout", "true")
		q.Set("stderr", "true")
		q.Set("tty", "true")
		q.Set("command", "/bin/sh")
		if claims.ContainerName != "" {
			q.Set("container", claims.ContainerName)
		}
		return fmt.Sprintf("/api/v1/namespaces/%s/pods/%s/exec",
			url.PathEscape(ns), url.PathEscape(name)), q, nil
	default:
		return "", nil, fmt.Errorf("unsupported console kind: %v", claims.Kind)
	}
}

func (d *SubresourceDialer) Dial(ctx context.Context, claims *consoleproxy.TicketClaims) (io.ReadWriteCloser, error) {
	if d.config == nil {
		return nil, errors.New("kubernetes rest config is required")
	}
	subPath, query, err := SubresourcePath(claims)
	if err != nil {
		return nil, err
	}

	u, err := url.Parse(d.config.Host)
	if err != nil {
		return nil, fmt.Errorf("parse apiserver host: %w", err)
	}
	switch strings.ToLower(u.Scheme) {
	case "https", "wss":
		u.Scheme = "wss"
	case "http", "ws", "":
		u.Scheme = "ws"
	default:
		u.Scheme = "wss"
	}
	u.Path = strings.TrimRight(u.Path, "/") + subPath
	if len(query) > 0 {
		u.RawQuery = query.Encode()
	}

	var tlsCfg *tls.Config
	if u.Scheme == "wss" {
		tlsCfg, err = rest.TLSConfigFor(d.config)
		if err != nil {
			return nil, fmt.Errorf("build tls config: %w", err)
		}
	}

	headers := auth.ImpersonationHeaders(claims.Actor, claims.Groups)
	token := strings.TrimSpace(d.config.BearerToken)
	if token == "" && d.config.BearerTokenFile != "" {
		if raw, readErr := os.ReadFile(d.config.BearerTokenFile); readErr == nil {
			token = strings.TrimSpace(string(raw))
		}
	}
	if token != "" {
		headers.Set("Authorization", "Bearer "+token)
	} else if d.config.Username != "" || d.config.Password != "" {
		creds := base64.StdEncoding.EncodeToString([]byte(d.config.Username + ":" + d.config.Password))
		headers.Set("Authorization", "Basic "+creds)
	}

	dialer := websocket.Dialer{
		TLSClientConfig: tlsCfg,
	}
	if claims.Kind == arkv1.ConsoleKind_CONSOLE_KIND_POD_EXEC {
		dialer.Subprotocols = []string{"v4.channel.k8s.io", "plain.kubevirt.io"}
	} else {
		dialer.Subprotocols = []string{"plain.kubevirt.io"}
	}

	conn, resp, err := dialer.DialContext(ctx, u.String(), headers)
	if err != nil {
		if resp != nil {
			return nil, fmt.Errorf("dial subresource (%d): %w", resp.StatusCode, err)
		}
		return nil, err
	}
	if resp != nil && resp.Body != nil {
		_ = resp.Body.Close()
	}

	return &wsReadWriteCloser{
		conn:      conn,
		k8sStream: conn.Subprotocol() == "v4.channel.k8s.io",
	}, nil
}

type wsReadWriteCloser struct {
	conn      *websocket.Conn
	k8sStream bool
	readMu    sync.Mutex
	writeMu   sync.Mutex
	reader    io.Reader
}

func (w *wsReadWriteCloser) Read(p []byte) (int, error) {
	w.readMu.Lock()
	defer w.readMu.Unlock()

	for {
		if w.reader == nil {
			_, r, err := w.conn.NextReader()
			if err != nil {
				return 0, err
			}
			if w.k8sStream {
				var ch [1]byte
				if _, err := io.ReadFull(r, ch[:]); err != nil {
					continue
				}
			}
			w.reader = r
		}
		n, err := w.reader.Read(p)
		if errors.Is(err, io.EOF) {
			w.reader = nil
			if n > 0 {
				return n, nil
			}
			continue
		}
		return n, err
	}
}

func (w *wsReadWriteCloser) Write(p []byte) (int, error) {
	w.writeMu.Lock()
	defer w.writeMu.Unlock()

	payload := p
	if w.k8sStream {
		buf := make([]byte, len(p)+1)
		buf[0] = 0
		copy(buf[1:], p)
		payload = buf
	}
	if err := w.conn.WriteMessage(websocket.BinaryMessage, payload); err != nil {
		return 0, err
	}
	return len(p), nil
}

func (w *wsReadWriteCloser) Close() error {
	return w.conn.Close()
}
