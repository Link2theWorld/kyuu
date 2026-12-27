package chatops

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha1"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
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
)

const (
	wsGUID          = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
	maxWSFrameBytes = 2 << 20 // 2 MiB max payload guard

	wsOpContinuation = 0x0
	wsOpText         = 0x1
	wsOpBinary       = 0x2
	wsOpClose        = 0x8
	wsOpPing         = 0x9
	wsOpPong         = 0xA
)

// WSConn provides a minimal RFC 6455 outbound WebSocket client connection using pure Go stdlib
// so Slack Socket Mode and Discord Gateway require zero third-party dependencies or public callback URLs.
type WSConn struct {
	conn       net.Conn
	br         *bufio.Reader
	writeMu    sync.Mutex
	maskFrames bool
	closeOnce  sync.Once
}

// DialWebSocket connects to a ws:// or wss:// endpoint and completes the RFC 6455 opening handshake.
func DialWebSocket(ctx context.Context, rawURL string, headers map[string]string) (*WSConn, error) {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil {
		return nil, fmt.Errorf("chatops(ws): invalid url: %w", err)
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "ws" && scheme != "wss" {
		return nil, fmt.Errorf("chatops(ws): unsupported scheme %q", u.Scheme)
	}
	host := u.Host
	if _, _, splitErr := net.SplitHostPort(host); splitErr != nil {
		if scheme == "wss" {
			host = net.JoinHostPort(host, "443")
		} else {
			host = net.JoinHostPort(host, "80")
		}
	}

	dialer := &net.Dialer{Timeout: 15 * time.Second}
	var conn net.Conn
	if scheme == "wss" {
		serverName := u.Hostname()
		tlsCfg := &tls.Config{
			ServerName: serverName,
			MinVersion: tls.VersionTLS12,
		}
		rawConn, err := dialer.DialContext(ctx, "tcp", host)
		if err != nil {
			return nil, fmt.Errorf("chatops(ws): dial tcp: %w", err)
		}
		tlsConn := tls.Client(rawConn, tlsCfg)
		if err := tlsConn.HandshakeContext(ctx); err != nil {
			_ = rawConn.Close()
			return nil, fmt.Errorf("chatops(ws): tls handshake: %w", err)
		}
		conn = tlsConn
	} else {
		conn, err = dialer.DialContext(ctx, "tcp", host)
		if err != nil {
			return nil, fmt.Errorf("chatops(ws): dial tcp: %w", err)
		}
	}

	var keyBytes [16]byte
	if _, err := io.ReadFull(rand.Reader, keyBytes[:]); err != nil {
		_ = conn.Close()
		return nil, err
	}
	wsKey := base64.StdEncoding.EncodeToString(keyBytes[:])

	path := u.RequestURI()
	if path == "" {
		path = "/"
	}

	var reqBuf bytes.Buffer
	fmt.Fprintf(&reqBuf, "GET %s HTTP/1.1\r\n", path)
	fmt.Fprintf(&reqBuf, "Host: %s\r\n", u.Host)
	reqBuf.WriteString("Upgrade: websocket\r\n")
	reqBuf.WriteString("Connection: Upgrade\r\n")
	fmt.Fprintf(&reqBuf, "Sec-WebSocket-Key: %s\r\n", wsKey)
	reqBuf.WriteString("Sec-WebSocket-Version: 13\r\n")
	reqBuf.WriteString("User-Agent: kyuu/0.2\r\n")
	for k, v := range headers {
		if strings.TrimSpace(k) != "" && strings.TrimSpace(v) != "" {
			fmt.Fprintf(&reqBuf, "%s: %s\r\n", k, v)
		}
	}
	reqBuf.WriteString("\r\n")

	_ = conn.SetDeadline(time.Now().Add(15 * time.Second))
	if _, err := conn.Write(reqBuf.Bytes()); err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("chatops(ws): send upgrade: %w", err)
	}

	br := bufio.NewReaderSize(conn, 32*1024)
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodGet})
	if err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("chatops(ws): read upgrade response: %w", err)
	}
	_ = conn.SetDeadline(time.Time{})

	if resp.StatusCode != http.StatusSwitchingProtocols {
		_ = resp.Body.Close()
		_ = conn.Close()
		return nil, fmt.Errorf("chatops(ws): unexpected upgrade status %d", resp.StatusCode)
	}
	wantAccept := computeWSAccept(wsKey)
	if strings.TrimSpace(resp.Header.Get("Sec-WebSocket-Accept")) != wantAccept {
		_ = conn.Close()
		return nil, errors.New("chatops(ws): invalid Sec-WebSocket-Accept header")
	}

	return &WSConn{
		conn:       conn,
		br:         br,
		maskFrames: true,
	}, nil
}

// NewServerWSConn upgrades an incoming HTTP request into a server-side WSConn (used by local test harnesses).
func NewServerWSConn(w http.ResponseWriter, r *http.Request) (*WSConn, error) {
	key := strings.TrimSpace(r.Header.Get("Sec-WebSocket-Key"))
	if key == "" {
		http.Error(w, "missing Sec-WebSocket-Key", http.StatusBadRequest)
		return nil, errors.New("chatops(ws): missing Sec-WebSocket-Key")
	}
	hj, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, "hijacking unsupported", http.StatusInternalServerError)
		return nil, errors.New("chatops(ws): hijacker unsupported")
	}
	conn, rw, err := hj.Hijack()
	if err != nil {
		return nil, err
	}
	accept := computeWSAccept(key)
	resp := "HTTP/1.1 101 Switching Protocols\r\n" +
		"Upgrade: websocket\r\n" +
		"Connection: Upgrade\r\n" +
		"Sec-WebSocket-Accept: " + accept + "\r\n\r\n"
	if _, err := rw.WriteString(resp); err != nil {
		_ = conn.Close()
		return nil, err
	}
	if err := rw.Flush(); err != nil {
		_ = conn.Close()
		return nil, err
	}
	return &WSConn{
		conn:       conn,
		br:         rw.Reader,
		maskFrames: false,
	}, nil
}

func computeWSAccept(key string) string {
	h := sha1.New()
	h.Write([]byte(key))
	h.Write([]byte(wsGUID))
	return base64.StdEncoding.EncodeToString(h.Sum(nil))
}

// WriteJSON encodes v as JSON and writes it as a single WebSocket text frame.
func (c *WSConn) WriteJSON(v any) error {
	raw, err := json.Marshal(v)
	if err != nil {
		return err
	}
	return c.WriteText(raw)
}

// WriteText writes payload as an RFC 6455 text frame (masked when client-side).
func (c *WSConn) WriteText(payload []byte) error {
	return c.writeFrame(wsOpText, payload)
}

// Close sends a close frame and closes the underlying transport connection.
func (c *WSConn) Close() error {
	var err error
	c.closeOnce.Do(func() {
		_ = c.writeFrame(wsOpClose, nil)
		err = c.conn.Close()
	})
	return err
}

// CloseWith is Close with a close code, for the side that ends a session.
func (c *WSConn) CloseWith(code uint16) error {
	_ = c.writeFrame(wsOpClose, binary.BigEndian.AppendUint16(nil, code))
	c.Drop()
	return nil
}

// Drop closes the transport connection without a close frame, which ends a session for good.
func (c *WSConn) Drop() {
	c.closeOnce.Do(func() { _ = c.conn.Close() })
}

// wsClosed means that the other side closed the connection. It holds its close code, or 0, and is io.EOF to errors.Is.
type wsClosed uint16

func (c wsClosed) Error() string { return fmt.Sprintf("chatops(ws): closed with code %d", uint16(c)) }

func (c wsClosed) Is(target error) bool { return target == io.EOF }

// ReadMessage reads the next complete text/binary message from the WebSocket connection,
// automatically replying to Ping frames with Pong and aborting when ctx is canceled.
func (c *WSConn) ReadMessage(ctx context.Context) ([]byte, error) {
	done := make(chan struct{})
	defer close(done)
	go func() {
		select {
		case <-ctx.Done():
			_ = c.conn.SetReadDeadline(time.Now())
		case <-done:
		}
	}()
	defer func() {
		_ = c.conn.SetReadDeadline(time.Time{})
	}()

	var msgBuf bytes.Buffer
	readingFrag := false

	for {
		fin, opcode, payload, err := c.readFrame()
		if err != nil {
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			return nil, err
		}
		switch opcode {
		case wsOpPing:
			_ = c.writeFrame(wsOpPong, payload)
		case wsOpPong:
			continue
		case wsOpClose:
			_ = c.Close()
			closed := wsClosed(0)
			if len(payload) >= 2 {
				closed = wsClosed(binary.BigEndian.Uint16(payload))
			}
			return nil, closed
		case wsOpText, wsOpBinary:
			msgBuf.Reset()
			if msgBuf.Len()+len(payload) > maxWSFrameBytes {
				return nil, errors.New("chatops(ws): message exceeds 2 MiB limit")
			}
			msgBuf.Write(payload)
			if fin {
				out := make([]byte, msgBuf.Len())
				copy(out, msgBuf.Bytes())
				return out, nil
			}
			readingFrag = true
		case wsOpContinuation:
			if !readingFrag {
				return nil, errors.New("chatops(ws): unexpected continuation frame")
			}
			if msgBuf.Len()+len(payload) > maxWSFrameBytes {
				return nil, errors.New("chatops(ws): fragmented message exceeds 2 MiB limit")
			}
			msgBuf.Write(payload)
			if fin {
				out := make([]byte, msgBuf.Len())
				copy(out, msgBuf.Bytes())
				return out, nil
			}
		}
	}
}

func (c *WSConn) writeFrame(opcode byte, payload []byte) error {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()

	var hdr [14]byte
	hdr[0] = 0x80 | (opcode & 0x0F) // FIN = 1
	maskBit := byte(0)
	if c.maskFrames {
		maskBit = 0x80
	}

	n := len(payload)
	hdrLen := 2
	switch {
	case n <= 125:
		hdr[1] = maskBit | byte(n)
	case n <= 65535:
		hdr[1] = maskBit | 126
		binary.BigEndian.PutUint16(hdr[2:4], uint16(n))
		hdrLen = 4
	default:
		hdr[1] = maskBit | 127
		binary.BigEndian.PutUint64(hdr[2:10], uint64(n))
		hdrLen = 10
	}

	var maskKey [4]byte
	if c.maskFrames {
		if _, err := io.ReadFull(rand.Reader, maskKey[:]); err != nil {
			return err
		}
		copy(hdr[hdrLen:hdrLen+4], maskKey[:])
		hdrLen += 4
	}

	frame := make([]byte, hdrLen+n)
	copy(frame[:hdrLen], hdr[:hdrLen])
	if c.maskFrames {
		for i := 0; i < n; i++ {
			frame[hdrLen+i] = payload[i] ^ maskKey[i%4]
		}
	} else {
		copy(frame[hdrLen:], payload)
	}

	_ = c.conn.SetWriteDeadline(time.Now().Add(10 * time.Second))
	_, err := c.conn.Write(frame)
	_ = c.conn.SetWriteDeadline(time.Time{})
	return err
}

func (c *WSConn) readFrame() (fin bool, opcode byte, payload []byte, err error) {
	var b01 [2]byte
	if _, err = io.ReadFull(c.br, b01[:]); err != nil {
		return false, 0, nil, err
	}
	fin = (b01[0] & 0x80) != 0
	opcode = b01[0] & 0x0F
	masked := (b01[1] & 0x80) != 0
	length := uint64(b01[1] & 0x7F)

	switch length {
	case 126:
		var ext [2]byte
		if _, err = io.ReadFull(c.br, ext[:]); err != nil {
			return false, 0, nil, err
		}
		length = uint64(binary.BigEndian.Uint16(ext[:]))
	case 127:
		var ext [8]byte
		if _, err = io.ReadFull(c.br, ext[:]); err != nil {
			return false, 0, nil, err
		}
		length = binary.BigEndian.Uint64(ext[:])
	}

	if length > maxWSFrameBytes {
		return false, 0, nil, errors.New("chatops(ws): frame payload exceeds 2 MiB limit")
	}

	var maskKey [4]byte
	if masked {
		if _, err = io.ReadFull(c.br, maskKey[:]); err != nil {
			return false, 0, nil, err
		}
	}

	payload = make([]byte, int(length))
	if length > 0 {
		if _, err = io.ReadFull(c.br, payload); err != nil {
			return false, 0, nil, err
		}
		if masked {
			for i := range payload {
				payload[i] ^= maskKey[i%4]
			}
		}
	}
	return fin, opcode, payload, nil
}
