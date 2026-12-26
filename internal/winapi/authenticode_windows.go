//go:build windows && (amd64 || arm64)

package winapi

import (
	"fmt"
	"runtime"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	wintrustVerify            = windows.NewLazySystemDLL("wintrust.dll")
	procWinVerifyTrust        = wintrustVerify.NewProc("WinVerifyTrust")
	crypt32Verify             = windows.NewLazySystemDLL("crypt32.dll")
	procCryptQueryObject      = crypt32Verify.NewProc("CryptQueryObject")
	procCryptMsgGetParam      = crypt32Verify.NewProc("CryptMsgGetParam")
	procCertFindCertInStore   = crypt32Verify.NewProc("CertFindCertificateInStore")
	procCertGetNameStringW    = crypt32Verify.NewProc("CertGetNameStringW")
	procCertFreeCertContext   = crypt32Verify.NewProc("CertFreeCertificateContext")
	procCertCloseStore        = crypt32Verify.NewProc("CertCloseStore")
	procCryptMsgClose         = crypt32Verify.NewProc("CryptMsgClose")
)

// VerifyAuthenticode checks PE WIN_CERTIFICATE padding (CVE-2013-3900), verifies
// the Windows Authenticode trust chain with revocation checking, and optionally
// confirms the signer subject contains requiredSubject (e.g., "SignPath Foundation").
func VerifyAuthenticode(path, requiredSubject string) (string, error) {
	signed, pErr := CheckPECertificatePadding(path)
	if pErr != nil {
		return "", fmt.Errorf("PE integrity check failed: %w", pErr)
	}
	if !signed {
		return "", fmt.Errorf("file is not Authenticode-signed")
	}

	pathPtr, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return "", err
	}

	fileInfo := windows.WinTrustFileInfo{
		Size:     uint32(unsafe.Sizeof(windows.WinTrustFileInfo{})),
		FilePath: pathPtr,
	}
	trustData := windows.WinTrustData{
		Size:                        uint32(unsafe.Sizeof(windows.WinTrustData{})),
		UIChoice:                    windows.WTD_UI_NONE,
		RevocationChecks:            windows.WTD_REVOKE_WHOLECHAIN,
		UnionChoice:                 windows.WTD_CHOICE_FILE,
		FileOrCatalogOrBlobOrSgnrOrCert: unsafe.Pointer(&fileInfo),
		StateAction:                     windows.WTD_STATEACTION_VERIFY,
	}
	action := windows.WINTRUST_ACTION_GENERIC_VERIFY_V2
	r1, _, _ := procWinVerifyTrust.Call(0, uintptr(unsafe.Pointer(&action)), uintptr(unsafe.Pointer(&trustData)))
	trustData.StateAction = windows.WTD_STATEACTION_CLOSE
	_, _, _ = procWinVerifyTrust.Call(0, uintptr(unsafe.Pointer(&action)), uintptr(unsafe.Pointer(&trustData)))
	runtime.KeepAlive(pathPtr)
	runtime.KeepAlive(&fileInfo)
	runtime.KeepAlive(&trustData)
	if r1 != 0 {
		return "", fmt.Errorf("Authenticode verification failed (status 0x%x)", uint32(r1))
	}

	subject, err := readSignerSubject(pathPtr)
	if err != nil {
		return "", err
	}
	if req := strings.TrimSpace(requiredSubject); req != "" {
		if !strings.Contains(strings.ToLower(subject), strings.ToLower(req)) {
			return subject, fmt.Errorf("unexpected signer %q (required %q)", subject, req)
		}
	}
	return subject, nil
}

func readSignerSubject(pathPtr *uint16) (string, error) {
	const (
		certQueryObjectFile          = 1
		certQueryContentFlagPKCSSign = 1 << 10
		certQueryFormatFlagBinary    = 1 << 1
		cmsgSignerInfoParam          = 6
		certFindSubjectCert          = 0x000B0000
		certNameSimpleDisplayType    = 4
		pkcs7ASN                     = 0x00010000
		x509ASN                      = 0x00000001
	)
	var enc, contentType, formatType uint32
	var store, msg uintptr
	r1, _, lastErr := procCryptQueryObject.Call(
		certQueryObjectFile,
		uintptr(unsafe.Pointer(pathPtr)),
		certQueryContentFlagPKCSSign,
		certQueryFormatFlagBinary,
		0,
		uintptr(unsafe.Pointer(&enc)),
		uintptr(unsafe.Pointer(&contentType)),
		uintptr(unsafe.Pointer(&formatType)),
		uintptr(unsafe.Pointer(&store)),
		uintptr(unsafe.Pointer(&msg)),
		0,
	)
	if r1 == 0 {
		return "", fmt.Errorf("CryptQueryObject failed: %w", lastErr)
	}
	defer func() {
		if store != 0 {
			_, _, _ = procCertCloseStore.Call(store, 0)
		}
		if msg != 0 {
			_, _, _ = procCryptMsgClose.Call(msg)
		}
	}()

	var siSize uint32
	r1, _, _ = procCryptMsgGetParam.Call(msg, cmsgSignerInfoParam, 0, 0, uintptr(unsafe.Pointer(&siSize)))
	if r1 == 0 || siSize < 40 {
		return "", fmt.Errorf("failed to read signer info size")
	}
	siBuf := make([]byte, siSize)
	r1, _, _ = procCryptMsgGetParam.Call(msg, cmsgSignerInfoParam, 0, uintptr(unsafe.Pointer(&siBuf[0])), uintptr(unsafe.Pointer(&siSize)))
	if r1 == 0 {
		return "", fmt.Errorf("failed to read signer info")
	}

	// Minimal CERT_INFO layout matching wincrypt.h on amd64:
	// dwVersion @ +0 (4B+4B pad), SerialNumber @ +8 (16B), SignatureAlgorithm @ +24 (24B), Issuer @ +48 (16B).
	type blob struct {
		cbData uint32
		_      uint32
		pbData uintptr
	}
	var certInfo struct {
		_            [8]byte
		SerialNumber blob
		_            [24]byte
		Issuer       blob
		_            [160]byte
	}
	// CMSG_SIGNER_INFO: Issuer @ +8 (16B), SerialNumber @ +24 (16B).
	certInfo.Issuer = *(*blob)(unsafe.Pointer(&siBuf[8]))
	certInfo.SerialNumber = *(*blob)(unsafe.Pointer(&siBuf[24]))

	ctxPtr, _, _ := procCertFindCertInStore.Call(
		store,
		x509ASN|pkcs7ASN,
		0,
		certFindSubjectCert,
		uintptr(unsafe.Pointer(&certInfo)),
		0,
	)
	runtime.KeepAlive(siBuf)
	runtime.KeepAlive(&certInfo)
	if ctxPtr == 0 {
		return "", fmt.Errorf("signer certificate not found in signature store")
	}
	defer func() { _, _, _ = procCertFreeCertContext.Call(ctxPtr) }()

	nameBuf := make([]uint16, 256)
	n, _, _ := procCertGetNameStringW.Call(ctxPtr, certNameSimpleDisplayType, 0, 0, uintptr(unsafe.Pointer(&nameBuf[0])), uintptr(len(nameBuf)))
	if n <= 1 {
		return "", fmt.Errorf("signer certificate subject name is empty")
	}
	return windows.UTF16ToString(nameBuf[:n-1]), nil
}
