package modules

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/base64"
	"fmt"
	"github.com/akha-security/akca/engine/internal/config"
	"golang.org/x/net/proxy"
	"net"
	"net/http"
	"net/url"
	"time"
)

type bufferedProxyConn struct {
	net.Conn
	reader *bufio.Reader
}

func (c *bufferedProxyConn) Read(b []byte) (int, error) { return c.reader.Read(b) }

// dialProxyTunnel never falls back to a direct target connection on proxy failure.
func dialProxyTunnel(ctx context.Context, address, rawProxy string, insecure bool) (net.Conn, error) {
	d := &net.Dialer{Timeout: 8 * time.Second}
	if rawProxy == "" {
		return d.DialContext(ctx, "tcp", address)
	}
	normalized, err := config.NormalizeProxyURL(rawProxy)
	if err != nil {
		return nil, err
	}
	u, err := url.Parse(normalized)
	if err != nil {
		return nil, err
	}
	if u.Scheme == "socks5" {
		p, err := proxy.FromURL(u, d)
		if err != nil {
			return nil, err
		}
		cd, ok := p.(proxy.ContextDialer)
		if !ok {
			return nil, fmt.Errorf("proxy does not support context dialing")
		}
		return cd.DialContext(ctx, "tcp", address)
	}
	port := "80"
	if u.Scheme == "https" {
		port = "443"
	}
	conn, err := d.DialContext(ctx, "tcp", hostPort(u, port))
	if err != nil {
		return nil, err
	}
	ok := false
	defer func() {
		if !ok {
			conn.Close()
		}
	}()
	setConnDeadline(conn, ctx, 8*time.Second)
	rawConn := conn
	stop := context.AfterFunc(ctx, func() { rawConn.Close() })
	defer stop()
	if u.Scheme == "https" {
		t := tls.Client(conn, &tls.Config{ServerName: u.Hostname(), InsecureSkipVerify: insecure, MinVersion: tls.VersionTLS12})
		if err = t.HandshakeContext(ctx); err != nil {
			return nil, err
		}
		conn = t
	}
	req := &http.Request{Method: http.MethodConnect, URL: &url.URL{Opaque: address}, Host: address, Header: make(http.Header)}
	if u.User != nil {
		password, _ := u.User.Password()
		req.Header.Set("Proxy-Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte(u.User.Username()+":"+password)))
	}
	if err = req.Write(conn); err != nil {
		return nil, err
	}
	reader := bufio.NewReader(conn)
	resp, err := http.ReadResponse(reader, req)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		resp.Body.Close()
		return nil, fmt.Errorf("proxy CONNECT rejected: HTTP %d", resp.StatusCode)
	}
	if err = ctx.Err(); err != nil {
		return nil, err
	}
	conn.SetDeadline(time.Time{})
	ok = true
	return &bufferedProxyConn{conn, reader}, nil
}
