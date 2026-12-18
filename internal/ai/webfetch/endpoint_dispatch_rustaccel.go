//go:build rustaccel

package webfetch

/*
#cgo CFLAGS: -I${SRCDIR}/../../../rust/liminwall-accel/include
#cgo LDFLAGS: ${SRCDIR}/../../../rust/liminwall-accel/target/release/libliminwall_accel.a
#cgo windows LDFLAGS: -lws2_32 -luserenv -lntdll -lbcrypt -lsynchronization
#cgo linux LDFLAGS: -lm -ldl -lpthread
#include "liminwall_accel.h"
*/
import "C"
import "unsafe"

func scanEndpointsDispatch(src []byte, maxMatches int, starts, lens []uint32) int {
	limit := maxMatches
	if len(starts) < limit {
		limit = len(starts)
	}
	if len(lens) < limit {
		limit = len(lens)
	}
	if limit <= 0 || len(src) < 4 {
		return 0
	}
	if len(src) < 64 {
		return scanEndpointsGo(src, limit, starts, lens)
	}
	return int(C.liminwall_webfetch_scan_endpoints(
		(*C.uint8_t)(unsafe.Pointer(&src[0])),
		C.size_t(len(src)),
		C.size_t(limit),
		(*C.uint32_t)(unsafe.Pointer(&starts[0])),
		(*C.uint32_t)(unsafe.Pointer(&lens[0])),
	))
}

// parseHTMLAndReconRust invokes the zero-DOM Rust AVX2 streaming HTML -> Markdown + Recon engine.
func parseHTMLAndReconRust(raw []byte, extractRecon bool) (string, string) {
	if len(raw) == 0 {
		return "", ""
	}
	var mdPtr, reconPtr *C.uint8_t
	var mdLen, reconLen C.size_t
	var flag C.uint8_t
	if extractRecon {
		flag = 1
	}
	ok := C.liminwall_webfetch_parse_fast(
		(*C.uint8_t)(unsafe.Pointer(&raw[0])),
		C.size_t(len(raw)),
		flag,
		&mdPtr, &mdLen,
		&reconPtr, &reconLen,
	)
	if ok == 0 {
		return "", ""
	}
	var md, recon string
	if mdPtr != nil {
		if mdLen > 0 {
			md = C.GoStringN((*C.char)(unsafe.Pointer(mdPtr)), C.int(mdLen))
		}
		C.liminwall_accel_free(mdPtr, mdLen)
	}
	if reconPtr != nil {
		if reconLen > 0 {
			recon = C.GoStringN((*C.char)(unsafe.Pointer(reconPtr)), C.int(reconLen))
		}
		C.liminwall_accel_free(reconPtr, reconLen)
	}
	return md, recon
}

func parseHTMLAndReconDispatch(raw []byte, withRecon bool) (string, string) {
	if md, recon, ok := parseHTMLAndReconRustTry(raw, withRecon); ok {
		return md, recon
	}
	if md, recon, ok := parseHTMLAndReconStreamingGo(raw, withRecon); ok {
		return md, recon
	}
	return parseHTMLAndReconDOM(raw, withRecon)
}

func parseHTMLAndReconRustTry(raw []byte, extractRecon bool) (string, string, bool) {
	if len(raw) == 0 {
		return "", "", true
	}
	var mdPtr, reconPtr *C.uint8_t
	var mdLen, reconLen C.size_t
	var flag C.uint8_t
	if extractRecon {
		flag = 1
	}
	ok := C.liminwall_webfetch_parse_fast(
		(*C.uint8_t)(unsafe.Pointer(&raw[0])),
		C.size_t(len(raw)),
		flag,
		&mdPtr, &mdLen,
		&reconPtr, &reconLen,
	)
	if ok == 0 {
		return "", "", false
	}
	var md, recon string
	if mdPtr != nil {
		if mdLen > 0 {
			md = C.GoStringN((*C.char)(unsafe.Pointer(mdPtr)), C.int(mdLen))
		}
		C.liminwall_accel_free(mdPtr, mdLen)
	}
	if reconPtr != nil {
		if reconLen > 0 {
			recon = C.GoStringN((*C.char)(unsafe.Pointer(reconPtr)), C.int(reconLen))
		}
		C.liminwall_accel_free(reconPtr, reconLen)
	}
	return md, recon, true
}
