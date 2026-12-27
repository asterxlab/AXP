// Loopback peer for the AXP-IP QUIC DATAGRAM-only profile.
package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"time"

	quic "github.com/quic-go/quic-go"
)

const alpn = "axp-ip-quic-datagram/0.1"

func identity(dir, role, remote string) (*tls.Config, error) {
	cert, err := tls.LoadX509KeyPair(filepath.Join(dir, role+".pem"), filepath.Join(dir, role+"-key.pem"))
	if err != nil {
		return nil, err
	}
	pem, err := os.ReadFile(filepath.Join(dir, remote+".pem"))
	if err != nil {
		return nil, err
	}
	trust := x509.NewCertPool()
	if !trust.AppendCertsFromPEM(pem) {
		return nil, errors.New("missing peer certificate")
	}
	return &tls.Config{
		Certificates: []tls.Certificate{cert}, RootCAs: trust, ClientCAs: trust,
		ClientAuth: tls.RequireAndVerifyClientCert, ServerName: "axp.test",
		MinVersion: tls.VersionTLS13, NextProtos: []string{alpn},
	}, nil
}

func packet(size int) []byte {
	payload := bytes.Repeat([]byte{0x5a}, size)
	copy(payload, []byte{0x45, 0, 0, 0, 0, 0, 0, 0, 64, 17, 0, 0, 192, 0, 2, 1, 192, 0, 2, 2})
	binary.BigEndian.PutUint16(payload[2:4], uint16(size))
	return payload
}

func exchange(ctx context.Context, conn *quic.Conn, serving, enabled bool) error {
	state := conn.ConnectionState()
	if state.TLS.NegotiatedProtocol != alpn || len(state.TLS.VerifiedChains) == 0 ||
		state.SupportsDatagrams.Local != enabled || !state.SupportsDatagrams.Remote {
		return errors.New("unexpected ALPN, authentication or DATAGRAM negotiation")
	}
	if enabled {
		for _, size := range []int{20, 1100} {
			expected := packet(size)
			if !serving {
				if err := conn.SendDatagram(expected); err != nil {
					return err
				}
			}
			wire, err := conn.ReceiveDatagram(ctx)
			if err != nil {
				return err
			}
			if !bytes.Equal(wire, expected) {
				return fmt.Errorf("unexpected IPv4 datagram for %d-byte exchange (received %d bytes)", size, len(wire))
			}
			if serving {
				if err := conn.SendDatagram(wire); err != nil {
					return err
				}
			}
		}
	}
	if !serving {
		return conn.CloseWithError(0, "verified")
	}
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-conn.Context().Done():
		var closed *quic.ApplicationError
		if err := context.Cause(conn.Context()); !errors.As(err, &closed) || !closed.Remote || closed.ErrorCode != 0 {
			return fmt.Errorf("unexpected peer shutdown: %w", err)
		}
		return nil
	}
}

func run(args []string) error {
	if len(args) != 4 || (args[0] != "server" && args[0] != "client") ||
		(args[3] != "echo" && !(args[0] == "server" && args[3] == "disabled")) {
		return errors.New("usage: quic-go-peer <client|server> <identity-dir> <port> <echo|disabled>")
	}
	role, dir, port, mode := args[0], args[1], args[2], args[3]
	serving := role == "server"
	other := "server"
	if serving {
		other = "client"
	}
	creds, err := identity(dir, role, other)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
	defer cancel()
	config := &quic.Config{EnableDatagrams: mode == "echo", MaxIncomingStreams: -1, MaxIncomingUniStreams: -1}
	address := net.JoinHostPort("127.0.0.1", port)
	if serving {
		listener, err := quic.ListenAddr(address, creds, config)
		if err != nil {
			return err
		}
		defer listener.Close()
		fmt.Println(listener.Addr().(*net.UDPAddr).Port)
		conn, err := listener.Accept(ctx)
		if err != nil {
			return err
		}
		return exchange(ctx, conn, true, config.EnableDatagrams)
	}
	conn, err := quic.DialAddr(ctx, address, creds, config)
	if err != nil {
		return err
	}
	return exchange(ctx, conn, false, true)
}

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
