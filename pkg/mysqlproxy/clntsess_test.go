package mysqlproxy

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net"
	"testing"
	"time"

	"github.com/go-mysql-org/go-mysql/client"
	"github.com/go-mysql-org/go-mysql/mysql"
	"github.com/go-mysql-org/go-mysql/server"
)

const (
	testUser     = "proxyuser"
	testPassword = "proxypass"
)

// selfSignedCert returns a server certificate for 127.0.0.1 and a pool that trusts it.
func selfSignedCert(t *testing.T) (tls.Certificate, *x509.CertPool) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "mysql-target"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1")},
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IsCA:                  true,
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(leaf)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: leaf}, pool
}

func newProvider(t *testing.T) *server.InMemoryProvider {
	t.Helper()
	p := server.NewInMemoryProvider()
	if err := p.AddUser(testUser, testPassword, mysql.AUTH_NATIVE_PASSWORD); err != nil {
		t.Fatal(err)
	}
	return p
}

// startTarget runs a single-connection MySQL server and reports, once its handshake
// completes, whether the accepted socket was upgraded to TLS.
func startTarget(t *testing.T, tlsConfig *tls.Config) (string, <-chan bool) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })

	srv := server.NewServer("8.0.12", mysql.DEFAULT_COLLATION_ID, mysql.AUTH_NATIVE_PASSWORD, nil, tlsConfig)
	provider := newProvider(t)
	encrypted := make(chan bool, 1)
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		sc, err := server.NewCustomizedConn(conn, srv, provider, server.EmptyHandler{})
		if err != nil {
			return
		}
		_, ok := sc.Conn.Conn.(*tls.Conn)
		encrypted <- ok
		sc.Close()
	}()
	return ln.Addr().String(), encrypted
}

// newClientConn builds the proxy's client-facing *server.Conn over an in-memory pipe,
// standing in for the application that connected to the proxy.
func newClientConn(t *testing.T) *server.Conn {
	t.Helper()
	appSide, proxySide := net.Pipe()
	t.Cleanup(func() { _ = appSide.Close(); _ = proxySide.Close() })

	go func() {
		dial := func(context.Context, string, string) (net.Conn, error) { return appSide, nil }
		_, _ = client.ConnectWithDialer(context.Background(), "tcp", "pipe", testUser, testPassword, "", dial)
	}()

	srv := server.NewServer("8.0.12", mysql.DEFAULT_COLLATION_ID, mysql.AUTH_NATIVE_PASSWORD, nil, nil)
	sc, err := server.NewCustomizedConn(proxySide, srv, newProvider(t), server.EmptyHandler{})
	if err != nil {
		t.Fatalf("client-side handshake: %v", err)
	}
	return sc
}

func connect(t *testing.T, addr string, targetTLS *tls.Config) error {
	t.Helper()
	sess := &ClientSess{
		ClientMysql:    newClientConn(t),
		TargetNet:      "tcp",
		TargetAddr:     addr,
		TargetUser:     testUser,
		TargetPassword: testPassword,
		TargetTLS:      targetTLS,
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	err := sess.ConnectToMySQL(ctx)
	if sess.TargetMysql != nil {
		t.Cleanup(func() { _ = sess.TargetMysql.Close() })
	}
	return err
}

func waitEncrypted(t *testing.T, ch <-chan bool) bool {
	t.Helper()
	select {
	case v := <-ch:
		return v
	case <-time.After(10 * time.Second):
		t.Fatal("target never completed its handshake")
		return false
	}
}

func TestConnectToMySQLUsesTargetTLS(t *testing.T) {
	cert, pool := selfSignedCert(t)
	addr, encrypted := startTarget(t, &tls.Config{Certificates: []tls.Certificate{cert}})

	err := connect(t, addr, &tls.Config{RootCAs: pool, ServerName: "127.0.0.1", MinVersion: tls.VersionTLS12})
	if err != nil {
		t.Fatalf("connect: %v", err)
	}
	if !waitEncrypted(t, encrypted) {
		t.Fatal("target connection was not encrypted")
	}
}

func TestConnectToMySQLWithoutTargetTLSStaysPlaintext(t *testing.T) {
	cert, _ := selfSignedCert(t)
	addr, encrypted := startTarget(t, &tls.Config{Certificates: []tls.Certificate{cert}})

	if err := connect(t, addr, nil); err != nil {
		t.Fatalf("connect: %v", err)
	}
	if waitEncrypted(t, encrypted) {
		t.Fatal("target connection was encrypted without TargetTLS")
	}
}

func TestConnectToMySQLFailsWhenTargetOffersNoTLS(t *testing.T) {
	_, pool := selfSignedCert(t)
	addr, _ := startTarget(t, nil)

	err := connect(t, addr, &tls.Config{RootCAs: pool, ServerName: "127.0.0.1"})
	if err == nil {
		t.Fatal("connected in plaintext although TargetTLS was set")
	}
}

func TestConnectToMySQLRejectsUntrustedCertificate(t *testing.T) {
	cert, _ := selfSignedCert(t)
	_, otherPool := selfSignedCert(t)
	addr, _ := startTarget(t, &tls.Config{Certificates: []tls.Certificate{cert}})

	err := connect(t, addr, &tls.Config{RootCAs: otherPool, ServerName: "127.0.0.1"})
	if err == nil {
		t.Fatal("connected to a target whose certificate is not trusted")
	}
}
