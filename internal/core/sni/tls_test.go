package sni

import (
	"encoding/binary"
	"testing"
)

func buildClientHelloRecord(serverName string) []byte {
	var extData []byte
	if serverName != "" {
		nameBytes := []byte(serverName)
		listLen := 1 + 2 + len(nameBytes)
		sniPayload := make([]byte, 2+listLen)
		binary.BigEndian.PutUint16(sniPayload[0:2], uint16(listLen))
		sniPayload[2] = tlsNameTypeHost
		binary.BigEndian.PutUint16(sniPayload[3:5], uint16(len(nameBytes)))
		copy(sniPayload[5:], nameBytes)

		extData = make([]byte, 4+len(sniPayload))
		binary.BigEndian.PutUint16(extData[0:2], tlsExtServerName)
		binary.BigEndian.PutUint16(extData[2:4], uint16(len(sniPayload)))
		copy(extData[4:], sniPayload)
	}

	var body []byte
	body = append(body, 0x03, 0x03) // legacy_version TLS 1.2 (also used in TLS 1.3)
	body = append(body, make([]byte, 32)...)
	body = append(body, 0x00)             // empty session_id
	body = append(body, 0x00, 0x02, 0x13, 0x01) // TLS_AES_128_GCM_SHA256
	body = append(body, 0x01, 0x00)       // null compression

	if len(extData) > 0 {
		lenBuf := make([]byte, 2)
		binary.BigEndian.PutUint16(lenBuf, uint16(len(extData)))
		body = append(body, lenBuf...)
		body = append(body, extData...)
	}

	hs := make([]byte, 4+len(body))
	hs[0] = tlsHandshakeHello
	hs[1] = byte(len(body) >> 16)
	hs[2] = byte(len(body) >> 8)
	hs[3] = byte(len(body))
	copy(hs[4:], body)

	rec := make([]byte, 5+len(hs))
	rec[0] = tlsRecordHandshake
	rec[1] = 0x03
	rec[2] = 0x01 // record version TLS 1.0 (standard for ClientHello)
	binary.BigEndian.PutUint16(rec[3:5], uint16(len(hs)))
	copy(rec[5:], hs)
	return rec
}

func TestParseTLSClientHelloSNI(t *testing.T) {
	rec := buildClientHelloRecord("rr1---sn-test.GoogleVideo.com.")
	host, ok, err := ParseTLSClientHelloSNI(rec)
	if err != nil {
		t.Fatalf("ParseTLSClientHelloSNI: %v", err)
	}
	if !ok || host != "rr1---sn-test.googlevideo.com" {
		t.Fatalf("got (%q, %v), want (rr1---sn-test.googlevideo.com, true)", host, ok)
	}

	// ClientHello with no extensions returns ("", false, nil).
	noSNI := buildClientHelloRecord("")
	host, ok, err = ParseTLSClientHelloSNI(noSNI)
	if err != nil || ok || host != "" {
		t.Fatalf("expected no SNI, got (%q, %v, %v)", host, ok, err)
	}

	// Non-TLS record is ignored cleanly.
	if _, ok, err := ParseTLSClientHelloSNI([]byte("GET / HTTP/1.1\r\n")); err != nil || ok {
		t.Fatalf("expected HTTP bytes ignored, got ok=%v err=%v", ok, err)
	}

	// Truncated ClientHello fails closed with error.
	if _, _, err := ParseTLSClientHelloSNI(rec[:len(rec)-10]); err == nil {
		t.Fatal("expected error for truncated ClientHello")
	}
}
