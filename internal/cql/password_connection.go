package cql

import (
	"encoding/binary"
	"errors"
	"io"
	"net"
	"sync"
	"sync/atomic"
)

// The driver accepts READY without consulting its authenticator. Guard each
// transport until AUTH_SUCCESS so pool growth and reconnects cannot bypass SASL.
type passwordConnection struct {
	net.Conn
	mu                sync.Mutex
	header            []byte
	remaining         int64
	authenticated     bool
	passwordRequested bool
	rejected          *atomic.Bool
}

func (c *passwordConnection) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.header) > 0 {
		return c.copyHeader(p), nil
	}
	if c.authenticated {
		return c.Conn.Read(p)
	}
	if c.remaining > 0 {
		if int64(len(p)) > c.remaining {
			p = p[:c.remaining]
		}
		n, err := c.Conn.Read(p)
		c.remaining -= int64(n)
		if errors.Is(err, io.EOF) && c.remaining > 0 {
			err = io.ErrUnexpectedEOF
		}
		return n, err
	}
	var header [9]byte
	if _, err := io.ReadFull(c.Conn, header[:]); err != nil {
		return 0, err
	}
	length := binary.BigEndian.Uint32(header[5:])
	if header[0] != 0x84 || length > 256*1024*1024 {
		_ = c.Close()
		return 0, errors.New("invalid CQL v4 authentication frame")
	}
	if header[4] == 2 {
		_ = c.Close()
		return 0, errors.New("server did not negotiate password authentication")
	}
	c.authenticated = header[4] == 16
	c.header = header[:]
	c.remaining = int64(length)
	if c.rejected != nil && header[1] == 0 {
		switch {
		case header[4] == 3 && length >= 2 && length <= 4096:
			body := make([]byte, length)
			if _, err := io.ReadFull(c.Conn, body); err != nil {
				return 0, err
			}
			c.passwordRequested = int(binary.BigEndian.Uint16(body[:2])) == len(body)-2 && string(body[2:]) == "org.apache.cassandra.auth.PasswordAuthenticator"
			c.header = append(c.header, body...)
			c.remaining = 0
		case header[4] == 0 && c.passwordRequested && length >= 6 && length <= 64*1024:
			body := make([]byte, length)
			if _, err := io.ReadFull(c.Conn, body); err != nil {
				return 0, err
			}
			if binary.BigEndian.Uint32(body[:4]) == 0x0100 && int(binary.BigEndian.Uint16(body[4:6])) == len(body)-6 {
				c.rejected.Store(true)
			}
			c.header = append(c.header, body...)
			c.remaining = 0
		}
	}
	return c.copyHeader(p), nil
}

func (c *passwordConnection) copyHeader(p []byte) int {
	n := copy(p, c.header)
	c.header = c.header[n:]
	return n
}
