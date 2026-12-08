package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"time"
)

// validateDNSResponse checks the transaction and the complete wire envelope.
// NXDOMAIN and NOERROR/NODATA are valid answers; transient DNS failures are
// errors so both encrypted and direct reserves receive the same signal.
func validateDNSResponse(query, response []byte, allowTruncated bool) error {
	q, err := parseQuestion(query)
	if err != nil {
		return err
	}
	if len(response) < 12 || response[2]&0x80 == 0 || response[2]&0x78 != query[2]&0x78 || binary.BigEndian.Uint16(response[:2]) != binary.BigEndian.Uint16(query[:2]) {
		return errors.New("upstream DNS transaction mismatch")
	}
	r, err := parseQuestion(response)
	if err != nil || r.Name != q.Name || r.QType != q.QType || r.QClass != q.QClass {
		return errors.New("upstream DNS question mismatch")
	}
	if response[2]&2 != 0 {
		if allowTruncated {
			return nil
		}
		return errors.New("truncated upstream DNS response")
	}
	off := r.QuestionEnd
	count := int(binary.BigEndian.Uint16(response[6:8])) + int(binary.BigEndian.Uint16(response[8:10])) + int(binary.BigEndian.Uint16(response[10:12]))
	for i := 0; i < count; i++ {
		var ok bool
		off, ok = skipDNSName(response, off)
		if !ok || off+10 > len(response) {
			return errors.New("malformed upstream DNS record")
		}
		length := int(binary.BigEndian.Uint16(response[off+8 : off+10]))
		if binary.BigEndian.Uint16(response[off:off+2]) == 41 && response[off+4] != 0 {
			return errors.New("upstream DNS extended error")
		}
		kind := binary.BigEndian.Uint16(response[off : off+2])
		dataStart := off + 10
		dataEnd := dataStart + length
		if dataEnd > len(response) {
			return errors.New("short upstream DNS record")
		}
		switch kind {
		case 1:
			if length != 4 {
				return errors.New("invalid upstream A record")
			}
		case 28:
			if length != 16 {
				return errors.New("invalid upstream AAAA record")
			}
		case 2, 5, 12:
			end, ok := skipDNSName(response, dataStart)
			if !ok || end != dataEnd {
				return errors.New("invalid upstream DNS name record")
			}
		case 6:
			end, ok := skipDNSName(response, dataStart)
			if !ok || end >= dataEnd {
				return errors.New("invalid upstream SOA")
			}
			end, ok = skipDNSName(response, end)
			if !ok || end+20 != dataEnd {
				return errors.New("invalid upstream SOA")
			}
		}
		off = dataEnd
	}
	if off != len(response) {
		return errors.New("trailing upstream DNS bytes")
	}
	if code := response[3] & 15; code == 2 || code == 5 {
		return fmt.Errorf("upstream DNS rcode %d", code)
	}
	return nil
}

func upstreamContext(ctx context.Context, timeoutMS int) (context.Context, context.CancelFunc) {
	if timeoutMS <= 0 {
		timeoutMS = 3000
	}
	return context.WithTimeout(ctx, time.Duration(timeoutMS)*time.Millisecond)
}

// bindConnection makes cancellation interrupt reads as well as dialing.
func bindConnection(ctx context.Context, conn net.Conn) func() {
	if deadline, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
	}
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	return func() { stop() }
}

// queryUDP uses one bounded budget for UDP and its RFC 7766 TCP retry.
func queryUDP(ctx context.Context, query []byte, server upstreamCfg) ([]byte, error) {
	ctx, cancel := upstreamContext(ctx, server.TimeoutMS)
	defer cancel()
	if server.Port == 0 {
		server.Port = 53
	}
	addr := net.JoinHostPort(server.Host, strconv.Itoa(server.Port))
	conn, err := (&net.Dialer{}).DialContext(ctx, "udp", addr)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	defer bindConnection(ctx, conn)()
	if _, err = conn.Write(query); err != nil {
		return nil, err
	}
	buf := make([]byte, 65535)
	n, err := conn.Read(buf)
	if err != nil {
		return nil, err
	}
	response := buf[:n]
	if err = validateDNSResponse(query, response, true); err != nil {
		return nil, err
	}
	if response[2]&2 != 0 {
		return queryTCP(ctx, query, addr)
	}
	return response, nil
}

func queryTCP(ctx context.Context, query []byte, addr string) ([]byte, error) {
	conn, err := (&net.Dialer{}).DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	defer bindConnection(ctx, conn)()
	return exchangeDNSStream(query, conn)
}

func exchangeDNSStream(query []byte, conn net.Conn) ([]byte, error) {
	if len(query) < 12 || len(query) > 65535 {
		return nil, errors.New("invalid DNS query size")
	}
	frame := make([]byte, len(query)+2)
	binary.BigEndian.PutUint16(frame, uint16(len(query)))
	copy(frame[2:], query)
	if _, err := io.Copy(conn, bytes.NewReader(frame)); err != nil {
		return nil, err
	}
	var header [2]byte
	if _, err := io.ReadFull(conn, header[:]); err != nil {
		return nil, err
	}
	length := int(binary.BigEndian.Uint16(header[:]))
	if length < 12 {
		return nil, errors.New("short DNS stream response")
	}
	response := make([]byte, length)
	if _, err := io.ReadFull(conn, response); err != nil {
		return nil, err
	}
	if err := validateDNSResponse(query, response, false); err != nil {
		return nil, err
	}
	return response, nil
}

// An upstream TCP retry may produce more data than the UDP client advertised.
// Keep the full answer for TCP/DoH/cache consumers and ask the UDP client to
// retry over TCP instead of sending an oversized, fragmented datagram.
func responseForUDP(query, response []byte) []byte {
	limit := 512
	q, err := parseQuestion(query)
	if err == nil {
		off := q.QuestionEnd
		for i := 0; i < int(binary.BigEndian.Uint16(query[10:12])); i++ {
			var ok bool
			off, ok = skipDNSName(query, off)
			if !ok || off+10 > len(query) {
				break
			}
			if binary.BigEndian.Uint16(query[off:off+2]) == 41 {
				limit = int(binary.BigEndian.Uint16(query[off+2 : off+4]))
				if limit < 512 {
					limit = 512
				}
				if limit > 4096 {
					limit = 4096
				}
				break
			}
			off += 10 + int(binary.BigEndian.Uint16(query[off+8:off+10]))
		}
	}
	if len(response) <= limit {
		return response
	}
	truncated := makeNoAnswerResponse(query)
	truncated[2] |= 2
	truncated[3] = truncated[3]&0xf0 | response[3]&15
	return truncated
}
