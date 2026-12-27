package winapi

import (
	"encoding/binary"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func buildSyntheticSignedPE(certPayload []byte) []byte {
	const peOff = 0x40
	const optOff = peOff + 24
	const optSize = 144 + 96 // ample room for PE32+ directories
	const secOff = optOff + optSize

	dwLen := uint32(8 + len(certPayload))
	paddedLen := int(dwLen)
	if rem := paddedLen % 8; rem != 0 {
		paddedLen += 8 - rem
	}
	buf := make([]byte, secOff+paddedLen)
	binary.LittleEndian.PutUint16(buf[0:2], peDOSMagic)
	binary.LittleEndian.PutUint32(buf[0x3C:0x40], peOff)
	copy(buf[peOff:peOff+4], []byte{'P', 'E', 0, 0})
	binary.LittleEndian.PutUint16(buf[peOff+20:peOff+22], optSize)
	binary.LittleEndian.PutUint16(buf[optOff:optOff+2], peOpt64Magic)
	binary.LittleEndian.PutUint32(buf[optOff+108:optOff+112], 16) // NumberOfRvaAndSizes

	// Security directory entry (index 4).
	dd4 := optOff + 112 + peSecDirIndex*8
	if len(certPayload) > 0 {
		binary.LittleEndian.PutUint32(buf[dd4:dd4+4], secOff)
		binary.LittleEndian.PutUint32(buf[dd4+4:dd4+8], uint32(paddedLen))
		binary.LittleEndian.PutUint32(buf[secOff:secOff+4], dwLen)
		binary.LittleEndian.PutUint16(buf[secOff+4:secOff+6], 0x0200)
		binary.LittleEndian.PutUint16(buf[secOff+6:secOff+8], winCertTypeP7)
		copy(buf[secOff+8:], certPayload)
	}
	return buf
}

func TestCheckPECertificatePadding(t *testing.T) {
	// Unsigned PE passes cleanly with signed=false.
	unsigned := buildSyntheticSignedPE(nil)
	signed, err := CheckPECertificatePaddingBytes(unsigned)
	if err != nil || signed {
		t.Fatalf("unsigned PE = (%v, %v), want (false, nil)", signed, err)
	}

	// Valid DER SEQUENCE (0x30, 0x04, 4 bytes) with 2 zero alignment bytes passes.
	goodDER := []byte{0x30, 0x04, 0x01, 0x02, 0x03, 0x04, 0x00, 0x00}
	signed, err = CheckPECertificatePaddingBytes(buildSyntheticSignedPE(goodDER))
	if err != nil || !signed {
		t.Fatalf("valid signed PE = (%v, %v), want (true, nil)", signed, err)
	}

	// Smuggled trailing payload (20 bytes after DER) fails closed.
	smuggled := append([]byte{0x30, 0x04, 0x01, 0x02, 0x03, 0x04}, make([]byte, 20)...)
	_, err = CheckPECertificatePaddingBytes(buildSyntheticSignedPE(smuggled))
	if err == nil || !strings.Contains(err.Error(), "CVE-2013-3900") {
		t.Fatalf("expected CVE-2013-3900 rejection, got %v", err)
	}
}

func TestReadFileLimitedRejectsOversizedFile(t *testing.T) {
	p := filepath.Join(t.TempDir(), "big.bin")
	if err := os.WriteFile(p, make([]byte, 128), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := readFileLimited(p, 64); err == nil {
		t.Fatal("expected oversized file to be rejected")
	}
	if b, err := readFileLimited(p, 128); err != nil || len(b) != 128 {
		t.Fatalf("exact-limit file = (%d, %v), want (128, nil)", len(b), err)
	}
}
