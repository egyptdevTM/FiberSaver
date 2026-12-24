package sni

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
)

const (
	// QUICv1Version is RFC 9000/9001 wire version 1.
	QUICv1Version uint32 = 0x00000001
)

// quicV1InitialSalt is the fixed RFC 9001 section 5.2 Initial salt.
var quicV1InitialSalt = []byte{
	0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17,
	0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad, 0xcc, 0xbb, 0x7f, 0x0a,
}

// QUICInitialKeys holds derived client Initial protection keys.
type QUICInitialKeys struct {
	ClientSecret []byte
	Key          []byte
	IV           []byte
	HP           []byte
}

// DeriveQUICv1ClientInitialKeys derives RFC 9001 section 5.2 client Initial
// secrets and keys from the client's Destination Connection ID (DCID).
func DeriveQUICv1ClientInitialKeys(dcid []byte) (QUICInitialKeys, error) {
	if len(dcid) == 0 || len(dcid) > 20 {
		return QUICInitialKeys{}, fmt.Errorf("invalid QUIC DCID length %d", len(dcid))
	}
	initialSecret := hkdfExtract(quicV1InitialSalt, dcid)
	clientSecret := hkdfExpandLabel(initialSecret, "client in", nil, 32)
	return QUICInitialKeys{
		ClientSecret: clientSecret,
		Key:          hkdfExpandLabel(clientSecret, "quic key", nil, 16),
		IV:           hkdfExpandLabel(clientSecret, "quic iv", nil, 12),
		HP:           hkdfExpandLabel(clientSecret, "quic hp", nil, 16),
	}, nil
}

// ParseQUICv1InitialSNI removes header protection, decrypts a QUIC v1 Initial
// packet payload using only Go stdlib crypto, extracts the first CRYPTO frame
// ClientHello, and returns its plaintext SNI without terminating TLS.
func ParseQUICv1InitialSNI(pkt []byte) (string, bool, error) {
	if len(pkt) < 7 {
		return "", false, nil
	}
	first := pkt[0]
	// Long header (bit 7 = 1), fixed bit (bit 6 = 1), Initial type (bits 5-4 = 0b00).
	if (first&0xC0) != 0xC0 || (first&0x30) != 0x00 {
		return "", false, nil
	}
	version := binary.BigEndian.Uint32(pkt[1:5])
	if version != QUICv1Version {
		return "", false, nil
	}
	pos := 5
	dcidLen := int(pkt[pos])
	pos++
	if dcidLen == 0 || dcidLen > 20 || pos+dcidLen > len(pkt) {
		return "", false, fmt.Errorf("invalid QUIC DCID bounds")
	}
	dcid := pkt[pos : pos+dcidLen]
	pos += dcidLen

	if pos >= len(pkt) {
		return "", false, fmt.Errorf("truncated QUIC SCID length")
	}
	scidLen := int(pkt[pos])
	pos++
	if scidLen > 20 || pos+scidLen > len(pkt) {
		return "", false, fmt.Errorf("invalid QUIC SCID bounds")
	}
	pos += scidLen

	tokenLen, n, err := readVarInt(pkt[pos:])
	if err != nil {
		return "", false, fmt.Errorf("invalid QUIC token length: %w", err)
	}
	pos += n
	if uint64(pos)+tokenLen > uint64(len(pkt)) {
		return "", false, fmt.Errorf("truncated QUIC token")
	}
	pos += int(tokenLen)

	pktLen, n, err := readVarInt(pkt[pos:])
	if err != nil {
		return "", false, fmt.Errorf("invalid QUIC packet length: %w", err)
	}
	pos += n
	if pktLen < 20 || uint64(pos)+pktLen > uint64(len(pkt)) {
		return "", false, fmt.Errorf("invalid QUIC Initial length %d", pktLen)
	}
	pnOffset := pos
	sampleOff := pnOffset + 4
	if sampleOff+16 > len(pkt) {
		return "", false, fmt.Errorf("truncated QUIC header protection sample")
	}

	keys, err := DeriveQUICv1ClientInitialKeys(dcid)
	if err != nil {
		return "", false, err
	}
	hpBlock, err := aes.NewCipher(keys.HP)
	if err != nil {
		return "", false, err
	}
	var mask [16]byte
	hpBlock.Encrypt(mask[:], pkt[sampleOff:sampleOff+16])

	unmaskedFirst := first ^ (mask[0] & 0x0F)
	pnLen := int(unmaskedFirst&0x03) + 1
	header := make([]byte, pnOffset+pnLen)
	copy(header, pkt[:pnOffset+pnLen])
	header[0] = unmaskedFirst
	var pktNum uint32
	for i := 0; i < pnLen; i++ {
		header[pnOffset+i] = pkt[pnOffset+i] ^ mask[1+i]
		pktNum = (pktNum << 8) | uint32(header[pnOffset+i])
	}

	ciphertextEnd := pnOffset + int(pktLen)
	ciphertext := pkt[pnOffset+pnLen : ciphertextEnd]

	block, err := aes.NewCipher(keys.Key)
	if err != nil {
		return "", false, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", false, err
	}
	nonce := make([]byte, len(keys.IV))
	copy(nonce, keys.IV)
	for i := 0; i < 4; i++ {
		nonce[len(nonce)-1-i] ^= byte(pktNum >> (8 * i))
	}
	plain, err := gcm.Open(nil, nonce, ciphertext, header)
	if err != nil {
		return "", false, fmt.Errorf("decrypt QUIC Initial failed: %w", err)
	}

	return extractSNIFromQUICFrames(plain)
}

func extractSNIFromQUICFrames(plain []byte) (string, bool, error) {
	const maxCryptoBuf = 16 * 1024
	type cryptoSeg struct {
		off  uint64
		data []byte
	}
	var segs []cryptoSeg

	pos := 0
	for pos < len(plain) {
		ft := plain[pos]
		pos++
		if ft == 0x00 || ft == 0x01 { // PADDING / PING
			continue
		}
		if ft == 0x02 || ft == 0x03 { // ACK (with or without ECN counts)
			_, n, err := readVarInt(plain[pos:]) // Largest Acknowledged
			if err != nil {
				return "", false, err
			}
			pos += n
			_, n, err = readVarInt(plain[pos:]) // ACK Delay
			if err != nil {
				return "", false, err
			}
			pos += n
			rangeCount, n, err := readVarInt(plain[pos:]) // ACK Range Count
			if err != nil {
				return "", false, err
			}
			pos += n
			_, n, err = readVarInt(plain[pos:]) // First ACK Range
			if err != nil {
				return "", false, err
			}
			pos += n
			for r := uint64(0); r < rangeCount; r++ {
				_, n, err = readVarInt(plain[pos:]) // Gap
				if err != nil {
					return "", false, err
				}
				pos += n
				_, n, err = readVarInt(plain[pos:]) // ACK Range Length
				if err != nil {
					return "", false, err
				}
				pos += n
			}
			if ft == 0x03 {
				for e := 0; e < 3; e++ { // ECT(0), ECT(1), ECN-CE
					_, n, err = readVarInt(plain[pos:])
					if err != nil {
						return "", false, err
					}
					pos += n
				}
			}
			continue
		}
		if ft != 0x06 { // Only CRYPTO carries ClientHello inside Initial
			break
		}
		off, n, err := readVarInt(plain[pos:])
		if err != nil {
			return "", false, err
		}
		pos += n
		flen, n, err := readVarInt(plain[pos:])
		if err != nil {
			return "", false, err
		}
		pos += n
		if uint64(pos)+flen > uint64(len(plain)) {
			return "", false, fmt.Errorf("truncated QUIC CRYPTO frame")
		}
		if off < maxCryptoBuf && flen > 0 {
			copyLen := flen
			if off+copyLen > maxCryptoBuf {
				copyLen = maxCryptoBuf - off
			}
			segs = append(segs, cryptoSeg{off: off, data: plain[pos : pos+int(copyLen)]})
		}
		pos += int(flen)
	}

	if len(segs) == 0 {
		return "", false, nil
	}
	// Fast path: single segment starting at offset 0.
	if len(segs) == 1 && segs[0].off == 0 {
		if len(segs[0].data) < 4 {
			return "", false, nil
		}
		return parseHandshakeClientHello(segs[0].data)
	}
	// Reassemble split or out-of-order CRYPTO frames into a contiguous buffer from offset 0.
	var maxEnd uint64
	for _, s := range segs {
		if e := s.off + uint64(len(s.data)); e > maxEnd {
			maxEnd = e
		}
	}
	if maxEnd > maxCryptoBuf {
		maxEnd = maxCryptoBuf
	}
	buf := make([]byte, maxEnd)
	filled := make([]bool, maxEnd)
	for _, s := range segs {
		for i, b := range s.data {
			idx := int(s.off) + i
			if idx >= len(buf) {
				break
			}
			buf[idx] = b
			filled[idx] = true
		}
	}
	contig := 0
	for contig < len(filled) && filled[contig] {
		contig++
	}
	if contig < 4 {
		return "", false, nil
	}
	return parseHandshakeClientHello(buf[:contig])
}

func readVarInt(b []byte) (uint64, int, error) {
	if len(b) == 0 {
		return 0, 0, fmt.Errorf("empty varint")
	}
	prefix := b[0] >> 6
	length := 1 << prefix
	if len(b) < length {
		return 0, 0, fmt.Errorf("truncated varint")
	}
	val := uint64(b[0] & 0x3F)
	for i := 1; i < length; i++ {
		val = (val << 8) | uint64(b[i])
	}
	return val, length, nil
}

func hkdfExtract(salt, ikm []byte) []byte {
	mac := hmac.New(sha256.New, salt)
	mac.Write(ikm)
	return mac.Sum(nil)
}

func hkdfExpandLabel(secret []byte, label string, context []byte, length int) []byte {
	fullLabel := "tls13 " + label
	info := make([]byte, 0, 2+1+len(fullLabel)+1+len(context))
	info = append(info, byte(length>>8), byte(length))
	info = append(info, byte(len(fullLabel)))
	info = append(info, fullLabel...)
	info = append(info, byte(len(context)))
	info = append(info, context...)

	var out []byte
	var prev []byte
	for counter := byte(1); len(out) < length; counter++ {
		mac := hmac.New(sha256.New, secret)
		mac.Write(prev)
		mac.Write(info)
		mac.Write([]byte{counter})
		prev = mac.Sum(nil)
		out = append(out, prev...)
	}
	return out[:length]
}
