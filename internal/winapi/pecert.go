package winapi

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"io"
	"os"
)

const (
	peDOSMagic          = 0x5A4D     // "MZ"
	peOpt32Magic        = 0x010B     // PE32
	peOpt64Magic        = 0x020B     // PE32+
	peSecDirIndex       = 4          // IMAGE_DIRECTORY_ENTRY_SECURITY
	winCertTypeP7       = 0x0002     // WIN_CERT_TYPE_PKCS_SIGNED_DATA
	winCertHdrSize      = uint32(8)  // dwLength (4) + wRevision (2) + wCertificateType (2)
	maxPECertCheckBytes = 128 << 20
)

func readFileLimited(path string, maxBytes int64) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	data, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > maxBytes {
		return nil, fmt.Errorf("file exceeds %d byte limit", maxBytes)
	}
	return data, nil
}

// CheckPECertificatePadding verifies that any PE IMAGE_DIRECTORY_ENTRY_SECURITY
// PKCS#7 WIN_CERTIFICATE entry contains no smuggled trailing bytes beyond standard
// 8-byte alignment padding (blocking CVE-2013-3900 style payload appending even when
// Windows EnableCertPaddingCheck is disabled).
// Returns (signed, err): signed=false with err=nil for unsigned PEs.
func CheckPECertificatePadding(path string) (bool, error) {
	data, err := readFileLimited(path, maxPECertCheckBytes)
	if err != nil {
		return false, err
	}
	return CheckPECertificatePaddingBytes(data)
}

// CheckPECertificatePaddingBytes validates WIN_CERTIFICATE PKCS#7 DER sizing in memory.
func CheckPECertificatePaddingBytes(data []byte) (bool, error) {
	if len(data) < 0x40 || binary.LittleEndian.Uint16(data[0:2]) != peDOSMagic {
		return false, fmt.Errorf("not a valid PE file (missing MZ header)")
	}
	peOff := int(binary.LittleEndian.Uint32(data[0x3C:0x40]))
	if peOff < 0 || peOff+24 > len(data) || !bytes.Equal(data[peOff:peOff+4], []byte{'P', 'E', 0, 0}) {
		return false, fmt.Errorf("not a valid PE file (missing PE signature)")
	}
	optSize := int(binary.LittleEndian.Uint16(data[peOff+20 : peOff+22]))
	optOff := peOff + 24
	if optOff+optSize > len(data) || optSize < 96 {
		return false, fmt.Errorf("truncated PE optional header")
	}
	magic := binary.LittleEndian.Uint16(data[optOff : optOff+2])
	var ddOff int
	var numRva uint32
	switch magic {
	case peOpt32Magic:
		if optSize < 136 {
			return false, fmt.Errorf("truncated PE32 data directories")
		}
		numRva = binary.LittleEndian.Uint32(data[optOff+92 : optOff+96])
		ddOff = optOff + 96
	case peOpt64Magic:
		if optSize < 152 {
			return false, fmt.Errorf("truncated PE32+ data directories")
		}
		numRva = binary.LittleEndian.Uint32(data[optOff+108 : optOff+112])
		ddOff = optOff + 112
	default:
		return false, fmt.Errorf("unsupported PE optional header magic 0x%x", magic)
	}
	if numRva <= peSecDirIndex {
		return false, nil
	}
	if ddOff+(peSecDirIndex+1)*8 > optOff+optSize || ddOff+(peSecDirIndex+1)*8 > len(data) {
		return false, fmt.Errorf("truncated PE security directory entry")
	}
	secOff := int(binary.LittleEndian.Uint32(data[ddOff+peSecDirIndex*8 : ddOff+peSecDirIndex*8+4]))
	secSize := int(binary.LittleEndian.Uint32(data[ddOff+peSecDirIndex*8+4 : ddOff+peSecDirIndex*8+8]))
	if secOff == 0 || secSize == 0 {
		return false, nil
	}
	if secOff < 0 || secOff+secSize > len(data) || secSize < int(winCertHdrSize) {
		return false, fmt.Errorf("invalid PE security directory bounds")
	}

	pos := secOff
	end := secOff + secSize
	foundP7 := false
	for pos < end {
		if pos+int(winCertHdrSize) > end {
			return true, fmt.Errorf("truncated WIN_CERTIFICATE header")
		}
		dwLen := binary.LittleEndian.Uint32(data[pos : pos+4])
		certType := binary.LittleEndian.Uint16(data[pos+6 : pos+8])
		if dwLen < winCertHdrSize || pos+int(dwLen) > end {
			return true, fmt.Errorf("invalid WIN_CERTIFICATE length %d", dwLen)
		}
		if certType == winCertTypeP7 {
			foundP7 = true
			payload := data[pos+int(winCertHdrSize) : pos+int(dwLen)]
			derLen, err := asn1ElementLength(payload)
			if err != nil {
				return true, fmt.Errorf("invalid PKCS#7 DER envelope: %w", err)
			}
			trailing := len(payload) - derLen
			if trailing < 0 || trailing > 7 {
				return true, fmt.Errorf("suspicious trailing bytes (%d) in PE signature (possible CVE-2013-3900 padding attack)", trailing)
			}
		}
		// Advance to next 8-byte aligned WIN_CERTIFICATE.
		step := int(dwLen)
		if rem := step % 8; rem != 0 {
			step += 8 - rem
		}
		pos += step
	}
	return foundP7, nil
}

// asn1ElementLength returns total encoded length (tag + length + content) of the
// first DER SEQUENCE element in b.
func asn1ElementLength(b []byte) (int, error) {
	if len(b) < 2 {
		return 0, fmt.Errorf("too short")
	}
	if b[0] != 0x30 {
		return 0, fmt.Errorf("expected ASN.1 SEQUENCE (0x30), got 0x%02x", b[0])
	}
	lenByte := int(b[1])
	if lenByte&0x80 == 0 {
		total := 2 + lenByte
		if total > len(b) {
			return 0, fmt.Errorf("declared length exceeds buffer")
		}
		return total, nil
	}
	numBytes := lenByte & 0x7F
	if numBytes == 0 || numBytes > 4 || 2+numBytes > len(b) {
		return 0, fmt.Errorf("invalid ASN.1 length encoding")
	}
	contentLen := 0
	for i := 0; i < numBytes; i++ {
		contentLen = (contentLen << 8) | int(b[2+i])
	}
	total := 2 + numBytes + contentLen
	if total < 0 || total > len(b) {
		return 0, fmt.Errorf("declared length exceeds buffer")
	}
	return total, nil
}
