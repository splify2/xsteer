package transport

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"io"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func testPair(t *testing.T) (string, string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	cert := &x509.Certificate{
		SerialNumber: big.NewInt(1), DNSNames: []string{"hub.example"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, cert, cert, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	priv, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	write := func(name, kind string, data []byte) string {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: kind, Bytes: data}), 0600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	return write("cert.pem", "CERTIFICATE", der), write("key.pem", "EC PRIVATE KEY", priv)
}

func TestVerifiedTransport(t *testing.T) {
	cert, key := testPair(t)
	other, otherKey := testPair(t)
	s, err := NewServer(cert, key)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := NewServer(cert, otherKey); err == nil {
		t.Fatal("принят чужой ключ")
	}
	if err := s.reload(other, otherKey); err != nil {
		t.Fatal(err)
	}
	if err := s.reload(cert, key); err != nil {
		t.Fatal(err)
	}
	if err := s.reload(other, key); err == nil {
		t.Fatal("принята неполная ротация")
	}
	if _, err := NewClient("hub.example", key); err == nil {
		t.Fatal("принят файл без корней")
	}
	for _, proto := range []string{"tcp", "quic"} {
		for _, tc := range []struct{ name, host, ca string }{
			{"ok", "hub.example", cert},
			{"wrong-name", "other.example", cert},
			{"wrong-ca", "hub.example", other},
		} {
			t.Run(proto+"/"+tc.name, func(t *testing.T) {
				c, err := NewClient(tc.host, tc.ca)
				if err != nil {
					t.Fatal(err)
				}
				ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
				defer cancel()
				deadline, _ := ctx.Deadline()
				var accept, dial func() (net.Conn, error)
				if proto == "tcp" {
					ln, err := net.Listen("tcp4", "127.0.0.1:0")
					if err != nil {
						t.Fatal(err)
					}
					defer ln.Close()
					accept = s.WrapTCP(ln).Accept
					dial = func() (net.Conn, error) { return c.DialTCP(ctx, &net.Dialer{}, ln.Addr().String()) }
				} else {
					ln, err := s.ListenQUIC("127.0.0.1:0", 0)
					if err != nil {
						t.Fatal(err)
					}
					defer ln.Close()
					accept = func() (net.Conn, error) {
						stream, err := ln.Accept(ctx)
						if err != nil {
							return nil, err
						}
						return stream(ctx)
					}
					dial = func() (net.Conn, error) { return c.DialQUIC(ctx, ln.Addr().String(), nil, 0) }
				}
				// Клиент открывает первый поток QUIC только при записи.
				received := make(chan error, 1)
				go func() {
					nc, err := accept()
					if err == nil {
						defer nc.Close()
						nc.SetDeadline(deadline)
						var b [4]byte
						_, err = io.ReadFull(nc, b[:])
						if err == nil && string(b[:]) != "ping" {
							err = errors.New("данные изменились")
						}
					}
					received <- err
				}()
				nc, err := dial()
				if nc != nil {
					defer nc.Close()
				}
				if tc.name != "ok" {
					var verify *tls.CertificateVerificationError
					if !errors.As(err, &verify) {
						t.Fatalf("ждали отказ проверки сертификата, получили %v", err)
					}
					return
				}
				if err != nil {
					t.Fatal(err)
				}
				nc.SetDeadline(deadline)
				if _, err := nc.Write([]byte("ping")); err != nil {
					t.Fatal(err)
				}
				if err := <-received; err != nil {
					t.Fatal(err)
				}
			})
		}
	}
}

func TestQUICClientHello(t *testing.T) {
	for _, name := range []string{"test.example", "192.0.2.9"} {
		client, err := NewClient(name, "")
		if err != nil {
			t.Fatal(err)
		}
		q := tls.QUICClient(&tls.QUICConfig{TLSConfig: client.cfg})
		q.SetTransportParameters([]byte{})
		if err = q.Start(t.Context()); err != nil {
			t.Fatal(err)
		}
		var hello []byte
		for e := q.NextEvent(); e.Kind != tls.QUICNoEvent; e = q.NextEvent() {
			if e.Kind == tls.QUICWriteData && e.Level == tls.QUICEncryptionLevelInitial {
				hello = append(hello, e.Data...)
			}
		}
		q.Close()
		if len(hello) == 0 || bytes.Contains(hello, []byte(".xst")) || bytes.Contains(hello, []byte(name)) != (net.ParseIP(name) == nil) {
			t.Fatal("QUIC ClientHello", name)
		}
	}
}
