package sni

import (
	"crypto/aes"
	"crypto/cipher"
	"encoding/binary"
	"encoding/hex"
	"testing"
)

func TestDeriveQUICv1ClientInitialKeysRFC9001A1(t *testing.T) {
	dcid, _ := hex.DecodeString("8394c8f03e515708")
	got, err := DeriveQUICv1ClientInitialKeys(dcid)
	if err != nil {
		t.Fatalf("DeriveQUICv1ClientInitialKeys: %v", err)
	}
	// Official RFC 9001 Appendix A.1 test vectors.
	if h := hex.EncodeToString(got.ClientSecret); h != "c00cf151ca5be075ed0ebfb5c80323c42d6b7db67881289af4008f1f6c357aea" {
		t.Fatalf("client_initial_secret mismatch: %s", h)
	}
	if h := hex.EncodeToString(got.Key); h != "1f369613dd76d5467730efcbe3b1a22d" {
		t.Fatalf("quic key mismatch: %s", h)
	}
	if h := hex.EncodeToString(got.IV); h != "fa044b2f42a3fd3b46fb255c" {
		t.Fatalf("quic iv mismatch: %s", h)
	}
	if h := hex.EncodeToString(got.HP); h != "9f50449e04a0e810283a1e9933adedd2" {
		t.Fatalf("quic hp mismatch: %s", h)
	}
}

func TestParseQUICv1InitialSNIRoundTrip(t *testing.T) {
	dcid, _ := hex.DecodeString("8394c8f03e515708")
	keys, err := DeriveQUICv1ClientInitialKeys(dcid)
	if err != nil {
		t.Fatalf("derive keys: %v", err)
	}
	rec := buildClientHelloRecord("rr2---sn-quic.googlevideo.com")
	hello := rec[5:] // strip TLS record header to form CRYPTO frame payload

	// Build CRYPTO frame (type 0x06, offset 0, len varint).
	var plain []byte
	plain = append(plain, 0x06, 0x00)
	plain = append(plain, byte(0x40|((len(hello)>>8)&0x3F)), byte(len(hello)))
	plain = append(plain, hello...)

	const pn = uint32(1)
	pnBytes := []byte{0x01}
	pktLen := len(pnBytes) + len(plain) + 16 // AEAD tag

	var header []byte
	header = append(header, 0xC0) // Initial, 1-byte PN
	ver := make([]byte, 4)
	binary.BigEndian.PutUint32(ver, QUICv1Version)
	header = append(header, ver...)
	header = append(header, byte(len(dcid)))
	header = append(header, dcid...)
	header = append(header, 0x00) // empty SCID
	header = append(header, 0x00) // empty token
	header = append(header, byte(0x40|((pktLen>>8)&0x3F)), byte(pktLen))
	pnOffset := len(header)
	header = append(header, pnBytes...)

	block, _ := aes.NewCipher(keys.Key)
	gcm, _ := cipher.NewGCM(block)
	nonce := make([]byte, len(keys.IV))
	copy(nonce, keys.IV)
	nonce[len(nonce)-1] ^= byte(pn)
	ciphertext := gcm.Seal(nil, nonce, plain, header)

	pkt := append(append([]byte(nil), header...), ciphertext...)
	// Apply header protection.
	hpBlock, _ := aes.NewCipher(keys.HP)
	var mask [16]byte
	hpBlock.Encrypt(mask[:], pkt[pnOffset+4:pnOffset+20])
	pkt[0] ^= mask[0] & 0x0F
	pkt[pnOffset] ^= mask[1]

	host, ok, err := ParseQUICv1InitialSNI(pkt)
	if err != nil {
		t.Fatalf("ParseQUICv1InitialSNI: %v", err)
	}
	if !ok || host != "rr2---sn-quic.googlevideo.com" {
		t.Fatalf("got (%q, %v), want (rr2---sn-quic.googlevideo.com, true)", host, ok)
	}
}

func TestExtractSNIFromQUICFramesWithACKAndSplitCrypto(t *testing.T) {
	rec := buildClientHelloRecord("split-quic.googlevideo.com")
	hello := rec[5:]
	split := len(hello) / 2
	part1 := hello[:split]
	part2 := hello[split:]

	var plain []byte
	// Prepend an ACK frame (0x02): largest=5, delay=10, rangeCount=0, firstRange=2.
	plain = append(plain, 0x02, 0x05, 0x0A, 0x00, 0x02)
	// Emit second CRYPTO segment first (out of order).
	plain = append(plain, 0x06)
	plain = append(plain, byte(0x40|((split>>8)&0x3F)), byte(split))
	plain = append(plain, byte(0x40|((len(part2)>>8)&0x3F)), byte(len(part2)))
	plain = append(plain, part2...)
	// Emit first CRYPTO segment second (offset 0).
	plain = append(plain, 0x06, 0x00)
	plain = append(plain, byte(0x40|((len(part1)>>8)&0x3F)), byte(len(part1)))
	plain = append(plain, part1...)

	host, ok, err := extractSNIFromQUICFrames(plain)
	if err != nil {
		t.Fatalf("extractSNIFromQUICFrames: %v", err)
	}
	if !ok || host != "split-quic.googlevideo.com" {
		t.Fatalf("got (%q, %v), want (split-quic.googlevideo.com, true)", host, ok)
	}
}
