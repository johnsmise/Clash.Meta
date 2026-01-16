//go:build ios && cgo

package log

/*
#include "../../bride.h"
*/
import "C"

import (
	log "github.com/sirupsen/logrus"
	"unsafe"
)

type tunnelWriter struct{}

func (w tunnelWriter) Write(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	cstr := C.CString(string(p))
	C.log_to_tunnel(cstr)
	C.free(unsafe.Pointer(cstr))
	return len(p), nil
}

func init() {
	log.SetOutput(tunnelWriter{})
}
