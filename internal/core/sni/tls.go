package sni

import (
	"encoding/binary"
	"fmt"
	"strings"
)

const (
	tlsRecordHandshake uint8 = 0x16
	tlsHandshakeHello  uint8 = 0x01
	tlsExtServerName   uint16 = 0x0000
	tlsNameTypeHost    uint8 = 0x00
)

// ParseTLSClientHelloSNI extracts the plaintext Server Name Indication (SNI)
// hostname from a single TLS ClientHello record without terminating TLS.
// Returns ("", false, nil) for non-ClientHello records or records without SNI
// (including ECH-hidden inner names where the outer name is a cover domain).
func ParseTLSClientHelloSNI(record []byte) (string, bool, error) {
	if len(record) < 5 {
		return "", false, nil
	}
	if record[0] != tlsRecordHandshake {
		return "", false, nil
	}
	// TLS record version must be 0x0300..0x0304.
	if record[1] != 0x03 || record[2] > 0x04 {
		return "", false, nil
	}
	recLen := int(binary.BigEndian.Uint16(record[3:5]))
	if recLen < 4 || len(record) < 5+recLen {
		return "", false, fmt.Errorf("truncated TLS record: have %d, need %d", len(record)-5, recLen)
	}
	return parseHandshakeClientHello(record[5 : 5+recLen])
}

func parseHandshakeClientHello(hs []byte) (string, bool, error) {
	if len(hs) < 4 || hs[0] != tlsHandshakeHello {
		return "", false, nil
	}
	hsLen := int(hs[1])<<16 | int(hs[2])<<8 | int(hs[3])
	if len(hs) < 4+hsLen {
		return "", false, fmt.Errorf("truncated TLS ClientHello: have %d, need %d", len(hs)-4, hsLen)
	}
	body := hs[4 : 4+hsLen]
	// legacy_version (2) + random (32) = 34 bytes minimum.
	if len(body) < 35 {
		return "", false, fmt.Errorf("ClientHello body too short: %d", len(body))
	}
	pos := 34

	// legacy_session_id
	sidLen := int(body[pos])
	pos++
	if pos+sidLen > len(body) {
		return "", false, fmt.Errorf("truncated session_id")
	}
	pos += sidLen

	// cipher_suites
	if pos+2 > len(body) {
		return "", false, fmt.Errorf("truncated cipher_suites length")
	}
	csLen := int(binary.BigEndian.Uint16(body[pos : pos+2]))
	pos += 2
	if pos+csLen > len(body) {
		return "", false, fmt.Errorf("truncated cipher_suites")
	}
	pos += csLen

	// legacy_compression_methods
	if pos+1 > len(body) {
		return "", false, fmt.Errorf("truncated compression_methods length")
	}
	cmLen := int(body[pos])
	pos++
	if pos+cmLen > len(body) {
		return "", false, fmt.Errorf("truncated compression_methods")
	}
	pos += cmLen

	// extensions (optional)
	if pos == len(body) {
		return "", false, nil
	}
	if pos+2 > len(body) {
		return "", false, fmt.Errorf("truncated extensions length")
	}
	extTotal := int(binary.BigEndian.Uint16(body[pos : pos+2]))
	pos += 2
	if pos+extTotal > len(body) {
		return "", false, fmt.Errorf("truncated extensions")
	}
	exts := body[pos : pos+extTotal]

	for len(exts) >= 4 {
		extType := binary.BigEndian.Uint16(exts[0:2])
		extLen := int(binary.BigEndian.Uint16(exts[2:4]))
		exts = exts[4:]
		if extLen > len(exts) {
			return "", false, fmt.Errorf("truncated extension %d", extType)
		}
		extData := exts[:extLen]
		exts = exts[extLen:]
		if extType != tlsExtServerName {
			continue
		}
		return parseSNIExtension(extData)
	}
	return "", false, nil
}

func parseSNIExtension(data []byte) (string, bool, error) {
	if len(data) < 2 {
		return "", false, fmt.Errorf("SNI extension too short")
	}
	listLen := int(binary.BigEndian.Uint16(data[0:2]))
	if listLen+2 > len(data) {
		return "", false, fmt.Errorf("truncated SNI server_name_list")
	}
	list := data[2 : 2+listLen]
	for len(list) >= 3 {
		nameType := list[0]
		nameLen := int(binary.BigEndian.Uint16(list[1:3]))
		list = list[3:]
		if nameLen > len(list) {
			return "", false, fmt.Errorf("truncated SNI name entry")
		}
		name := string(list[:nameLen])
		list = list[nameLen:]
		if nameType == tlsNameTypeHost {
			if clean := strings.ToLower(strings.TrimRight(name, ".")); clean != "" {
				return clean, true, nil
			}
		}
	}
	return "", false, nil
}
