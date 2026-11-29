package cql

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"strconv"
	"testing"
	"time"
)

func authenticationFrame(opcode byte, body []byte) []byte {
	frame := []byte{0x84, 0, 0, 0, opcode, 0, 0, 0, 0}
	binary.BigEndian.PutUint32(frame[5:], uint32(len(body)))
	return append(frame, body...)
}

func TestPasswordConnectionPreservesFragmentedAndCoalescedFrames(t *testing.T) {
	frames := append(authenticationFrame(6, []byte{0, 0}), authenticationFrame(3, cqlString("org.apache.cassandra.auth.PasswordAuthenticator"))...)
	frames = append(frames, authenticationFrame(16, []byte{0, 0, 0, 0})...)
	frames = append(frames, authenticationFrame(2, nil)...)
	for _, writeSize := range []int{1, 2, 7, len(frames)} {
		for _, readSize := range []int{1, 4, 9, len(frames)} {
			t.Run(testSizeName(writeSize, readSize), func(t *testing.T) {
				client, server := net.Pipe()
				t.Cleanup(func() { _ = client.Close(); _ = server.Close() })
				_ = client.SetDeadline(time.Now().Add(time.Second))
				go func() {
					defer func() { _ = server.Close() }()
					for offset := 0; offset < len(frames); offset += writeSize {
						if _, err := server.Write(frames[offset:min(offset+writeSize, len(frames))]); err != nil {
							return
						}
					}
				}()
				guard := &passwordConnection{Conn: client}
				var got bytes.Buffer
				buffer := make([]byte, readSize)
				for {
					n, err := guard.Read(buffer)
					got.Write(buffer[:n])
					if errors.Is(err, io.EOF) {
						break
					}
					if err != nil {
						t.Fatal(err)
					}
				}
				if !bytes.Equal(got.Bytes(), frames) {
					t.Fatal("authentication gate changed the wire frames")
				}
			})
		}
	}
}

func testSizeName(writeSize, readSize int) string {
	return "write=" + strconv.Itoa(writeSize) + "/read=" + strconv.Itoa(readSize)
}

func TestPasswordConnectionRejectsUnauthenticatedReadyAndInvalidHeaders(t *testing.T) {
	negativeLength := authenticationFrame(6, nil)
	binary.BigEndian.PutUint32(negativeLength[5:], 0xffffffff)
	oversized := authenticationFrame(6, nil)
	binary.BigEndian.PutUint32(oversized[5:], 256*1024*1024+1)
	wrongVersion := authenticationFrame(6, nil)
	wrongVersion[0] = 0x85
	for _, tc := range []struct {
		name   string
		frames []byte
	}{
		{"ready", authenticationFrame(2, nil)},
		{"ready after supported", append(authenticationFrame(6, []byte{0, 0}), authenticationFrame(2, nil)...)},
		{"negative length", negativeLength}, {"oversized", oversized}, {"wrong version", wrongVersion},
		{"truncated header", []byte{0x84, 0, 0}},
		{"truncated body", authenticationFrame(6, []byte{0, 0})[:10]},
	} {
		t.Run(tc.name, func(t *testing.T) {
			client, server := net.Pipe()
			t.Cleanup(func() { _ = client.Close(); _ = server.Close() })
			_ = client.SetDeadline(time.Now().Add(time.Second))
			go func() { _, _ = server.Write(tc.frames); _ = server.Close() }()
			_, err := io.ReadAll(&passwordConnection{Conn: client})
			if err == nil {
				t.Fatal("unsafe authentication frame was accepted")
			}
		})
	}
}
