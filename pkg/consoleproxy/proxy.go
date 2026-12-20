package consoleproxy

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/ark-cloud-os/ark-control-plane/pkg/cache"
	arkv1 "github.com/ark-cloud-os/ark-proto/gen/go/ark/v1"
	"github.com/gorilla/websocket"
)

const (
	TicketTTL  = 30 * time.Second
	bufferSize = 32 * 1024
)

type TicketClaims struct {
	Nonce         string            `json:"nonce"`
	TenantID      string            `json:"tenant_id"`
	WorkloadID    string            `json:"workload_id"`
	Kind          arkv1.ConsoleKind `json:"kind"`
	ContainerName string            `json:"container_name,omitempty"`
	Actor         string            `json:"actor,omitempty"`
	Groups        []string          `json:"groups,omitempty"`
	ExpiresAtUnix int64             `json:"exp"`
}

type K8sStreamDialer interface {
	Dial(ctx context.Context, claims *TicketClaims) (io.ReadWriteCloser, error)
}

type Proxy struct {
	mu             sync.Mutex
	secret         []byte
	used           map[string]int64
	store          *cache.Store
	dialer         K8sStreamDialer
	allowedOrigins map[string]bool
	bufPool        sync.Pool
	upgrader       websocket.Upgrader
}

func NewProxy(secret []byte, store *cache.Store, dialer K8sStreamDialer) *Proxy {
	return NewProxyWithOrigins(secret, store, dialer, nil)
}

func NewProxyWithOrigins(secret []byte, store *cache.Store, dialer K8sStreamDialer, origins []string) *Proxy {
	if len(secret) == 0 {
		secret = make([]byte, 32)
		_, _ = rand.Read(secret)
	}
	allowed := map[string]bool{
		"http://localhost:5173": true,
		"http://127.0.0.1:5173": true,
	}
	if len(origins) > 0 {
		allowed = make(map[string]bool, len(origins))
		for _, o := range origins {
			if trimmed := strings.TrimSpace(o); trimmed != "" {
				allowed[trimmed] = true
			}
		}
	}
	p := &Proxy{
		secret:         secret,
		used:           make(map[string]int64),
		store:          store,
		dialer:         dialer,
		allowedOrigins: allowed,
		bufPool: sync.Pool{
			New: func() any {
				b := make([]byte, bufferSize)
				return &b
			},
		},
	}
	p.upgrader = websocket.Upgrader{
		ReadBufferSize:  bufferSize,
		WriteBufferSize: bufferSize,
		CheckOrigin:     p.checkOrigin,
	}
	return p
}

func (p *Proxy) SetAllowedOrigins(origins []string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	allowed := make(map[string]bool, len(origins))
	for _, o := range origins {
		if trimmed := strings.TrimSpace(o); trimmed != "" {
			allowed[trimmed] = true
		}
	}
	p.allowedOrigins = allowed
}

func hostWithoutPort(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if h, _, err := net.SplitHostPort(trimmed); err == nil {
		return strings.Trim(h, "[]")
	}
	return strings.Trim(trimmed, "[]")
}

func (p *Proxy) checkOrigin(r *http.Request) bool {
	origin := r.Header.Get("Origin")
	if origin == "" {
		return true
	}
	p.mu.Lock()
	allowed := p.allowedOrigins
	p.mu.Unlock()
	if allowed["*"] || allowed[origin] {
		return true
	}
	if u, err := url.Parse(origin); err == nil && u.Host != "" {
		if strings.EqualFold(u.Host, r.Host) {
			return true
		}
		if xfh := strings.TrimSpace(strings.Split(r.Header.Get("X-Forwarded-Host"), ",")[0]); xfh != "" &&
			strings.EqualFold(hostWithoutPort(xfh), hostWithoutPort(r.Host)) &&
			strings.EqualFold(u.Host, xfh) {
			return true
		}
	}
	return false
}

func (p *Proxy) IssueTicket(tenantID, workloadID string, kind arkv1.ConsoleKind, containerName string) (string, time.Time, error) {
	return p.IssueTicketWithIdentity(tenantID, workloadID, kind, containerName, "", nil)
}

func (p *Proxy) IssueTicketWithIdentity(
	tenantID, workloadID string,
	kind arkv1.ConsoleKind,
	containerName, actor string,
	groups []string,
) (string, time.Time, error) {
	if strings.TrimSpace(workloadID) == "" {
		return "", time.Time{}, errors.New("workload_id is required")
	}
	var nonceBytes [12]byte
	if _, err := rand.Read(nonceBytes[:]); err != nil {
		return "", time.Time{}, err
	}
	exp := time.Now().UTC().Add(TicketTTL)
	claims := TicketClaims{
		Nonce:         hex.EncodeToString(nonceBytes[:]),
		TenantID:      tenantID,
		WorkloadID:    workloadID,
		Kind:          kind,
		ContainerName: containerName,
		Actor:         actor,
		Groups:        append([]string(nil), groups...),
		ExpiresAtUnix: exp.UnixNano(),
	}
	raw, err := json.Marshal(claims)
	if err != nil {
		return "", time.Time{}, err
	}
	payload := base64.RawURLEncoding.EncodeToString(raw)
	sig := p.sign(payload)
	return payload + "." + sig, exp, nil
}

func (p *Proxy) ValidateAndConsumeTicket(token string) (*TicketClaims, error) {
	parts := strings.Split(token, ".")
	if len(parts) != 2 {
		return nil, errors.New("malformed ticket")
	}
	expectedSig := p.sign(parts[0])
	if !hmac.Equal([]byte(parts[1]), []byte(expectedSig)) {
		return nil, errors.New("invalid ticket signature")
	}
	raw, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return nil, errors.New("invalid ticket encoding")
	}
	var claims TicketClaims
	if err := json.Unmarshal(raw, &claims); err != nil {
		return nil, errors.New("invalid ticket claims")
	}
	now := time.Now().UTC().UnixNano()
	if now > claims.ExpiresAtUnix {
		return nil, errors.New("ticket expired")
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	for k, exp := range p.used {
		if now > exp {
			delete(p.used, k)
		}
	}
	if _, alreadyUsed := p.used[claims.Nonce]; alreadyUsed {
		return nil, errors.New("ticket already consumed")
	}
	p.used[claims.Nonce] = claims.ExpiresAtUnix
	return &claims, nil
}

func (p *Proxy) HandleWebSocket(w http.ResponseWriter, r *http.Request) {
	ticket := r.URL.Query().Get("ticket")
	claims, err := p.ValidateAndConsumeTicket(ticket)
	if err != nil {
		http.Error(w, err.Error(), http.StatusUnauthorized)
		return
	}
	conn, err := p.upgrader.Upgrade(w, r, nil)
	if err != nil {
		return
	}
	defer conn.Close()

	if p.dialer != nil {
		stream, err := p.dialer.Dial(r.Context(), claims)
		if err != nil {
			_ = conn.WriteMessage(websocket.TextMessage, []byte("stream dial error: "+err.Error()+"\r\n"))
			return
		}
		defer stream.Close()
		p.bridgeStream(r.Context(), conn, stream)
		return
	}

	p.serveSimulatedShell(conn, claims)
}

func (p *Proxy) bridgeStream(ctx context.Context, conn *websocket.Conn, stream io.ReadWriteCloser) {
	done := make(chan struct{}, 2)

	go func() {
		defer func() { done <- struct{}{} }()
		bufPtr := p.bufPool.Get().(*[]byte)
		defer p.bufPool.Put(bufPtr)
		buf := *bufPtr
		for {
			select {
			case <-ctx.Done():
				return
			default:
			}
			n, err := stream.Read(buf)
			if n > 0 {
				if wErr := conn.WriteMessage(websocket.BinaryMessage, buf[:n]); wErr != nil {
					return
				}
			}
			if err != nil {
				return
			}
		}
	}()

	go func() {
		defer func() { done <- struct{}{} }()
		for {
			_, msg, err := conn.ReadMessage()
			if err != nil {
				return
			}
			if _, wErr := stream.Write(msg); wErr != nil {
				return
			}
		}
	}()

	<-done
}

func (p *Proxy) serveSimulatedShell(conn *websocket.Conn, claims *TicketClaims) {
	host := claims.WorkloadID
	ip := "10.20.1.10"
	if p.store != nil {
		if w, ok := p.store.GetWorkload(claims.TenantID, claims.WorkloadID); ok {
			host = w.Name
			if w.Spec != nil && len(w.Spec.Nics) > 0 && w.Spec.Nics[0].IpAddress != "" {
				ip = w.Spec.Nics[0].IpAddress
			}
		}
	}

	bufPtr := p.bufPool.Get().(*[]byte)
	defer p.bufPool.Put(bufPtr)
	scratch := *bufPtr

	banner := fmt.Sprintf("Connected to Ark %s console (%s)\r\nType 'help' for available commands.\r\n%s# ", consoleKindLabel(claims.Kind), host, host)
	if err := conn.WriteMessage(websocket.TextMessage, []byte(banner)); err != nil {
		return
	}

	var lineBuf bytes.Buffer
	for {
		_, data, err := conn.ReadMessage()
		if err != nil {
			return
		}
		n := copy(scratch, data)
		chunk := string(scratch[:n])
		if strings.ContainsAny(chunk, "\r\n") {
			for _, rawLine := range strings.Split(strings.ReplaceAll(chunk, "\r\n", "\n"), "\n") {
				lineBuf.WriteString(rawLine)
				cmd := strings.TrimSpace(lineBuf.String())
				lineBuf.Reset()
				if cmd == "" {
					continue
				}
				if cmd == "exit" {
					_ = conn.WriteMessage(websocket.TextMessage, []byte("logout\r\n"))
					_ = conn.WriteControl(websocket.CloseMessage, websocket.FormatCloseMessage(websocket.CloseNormalClosure, "session closed"), time.Now().Add(time.Second))
					return
				}
				resp := p.evalShellCommand(cmd, host, ip) + fmt.Sprintf("%s# ", host)
				if err := conn.WriteMessage(websocket.TextMessage, []byte(resp)); err != nil {
					return
				}
			}
			continue
		}
		lineBuf.WriteString(chunk)
	}
}

func (p *Proxy) evalShellCommand(cmd, host, ip string) string {
	switch cmd {
	case "uname -a":
		return fmt.Sprintf("Linux %s 6.12.11-talos #1 SMP PREEMPT_DYNAMIC x86_64 GNU/Linux\r\n", host)
	case "ip addr":
		return fmt.Sprintf("1: lo: <LOOPBACK,UP> mtu 65536\r\n    inet 127.0.0.1/8 scope host lo\r\n2: eth0: <BROADCAST,MULTICAST,UP> mtu 1450\r\n    inet %s/24 brd 10.20.1.255 scope global eth0\r\n", ip)
	case "uptime":
		return " 00:42:17 up 14 days,  3:18,  1 user,  load average: 0.24, 0.19, 0.15\r\n"
	case "systemctl status":
		return fmt.Sprintf("● %s\r\n    State: running\r\n    Units: 48 loaded (active: 48)\r\n", host)
	case "help":
		return "Available commands: uname -a, ip addr, uptime, systemctl status, help, exit\r\n"
	default:
		return fmt.Sprintf("arksh: %s: executed on %s\r\n", cmd, host)
	}
}

func (p *Proxy) sign(payload string) string {
	mac := hmac.New(sha256.New, p.secret)
	_, _ = mac.Write([]byte(payload))
	return base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}

func consoleKindLabel(k arkv1.ConsoleKind) string {
	switch k {
	case arkv1.ConsoleKind_CONSOLE_KIND_VNC:
		return "VNC"
	case arkv1.ConsoleKind_CONSOLE_KIND_SERIAL:
		return "Serial"
	case arkv1.ConsoleKind_CONSOLE_KIND_POD_EXEC:
		return "Pod Exec"
	default:
		return "Console"
	}
}
