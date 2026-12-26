// Package main is the single Go library with the Android engines (ADR-0016).
//
// One library means one Go runtime in the process. It holds at most one running engine and
// exposes a C API that Rust calls directly. No engine code is copied here: go.mod pins upstream,
// and pins.json the C sources of ByeDPI.
package main

/*
#include <stdint.h>
#include <stdlib.h>

// The line is valid only during the call. It is raw engine output: redact it before use.
typedef void (*bydlo_log_fn)(const char *line);
typedef int32_t (*bydlo_cancelled_fn)(void);
static inline int32_t bydlo_cancelled(bydlo_cancelled_fn check) { return check(); }

static inline void bydlo_call_log(bydlo_log_fn log, const char *line) { log(line); }
*/
import "C"

import (
	"errors"
	"fmt"
	"io"
	"runtime/debug"
	"strings"
	"sync"
	"unsafe"

	"github.com/xtls/xray-core/core"
	"golang.org/x/sys/unix"
)

// Engine numbers, shared with crates/bydlo-runtime/src/engines/library.rs.
const (
	engineSingBox   = 1
	engineXray      = 2
	engineAmneziaWG = 3
	engineByeDPI    = 4
)

// Results of bydlo_engines_start, shared with the same Rust file.
const (
	resultOK      = 0
	resultBusy    = 1
	resultInvalid = 2
	resultFailed  = 3
)

// noTun is the descriptor value for an engine without a TUN device (local proxy mode).
const noTun = -1

type logSink func(line string)

func (l logSink) errorf(format string, args ...any) {
	l("[ERROR] " + fmt.Sprintf(format, args...))
}

var (
	// access serialises start and stop: callers may use different threads.
	access  sync.Mutex
	running io.Closer

	// A stopped engine can still have a pending log callback. Drain it before
	// replacing the Rust sink, and drop subsequent events from this instance.
	output struct {
		sync.RWMutex
		current uint64
	}
)

// bydlo_engines_start runs one engine and blocks until it is ready or has failed.
// The library duplicates tun_fd; the caller keeps its own descriptor and closes it.
//
//export bydlo_engines_start
func bydlo_engines_start(engine C.int32_t, config *C.char, tunFd C.int32_t, log C.bydlo_log_fn, check C.bydlo_cancelled_fn) C.int32_t {
	if config == nil || log == nil || check == nil {
		return resultInvalid
	}
	access.Lock()
	defer access.Unlock()
	if running != nil {
		return resultBusy
	}
	cancelled := func() bool { return C.bydlo_cancelled(check) != 0 }
	if cancelled() {
		return resultFailed
	}
	output.Lock()
	output.current++
	id := output.current
	output.Unlock()
	lines := logSink(func(line string) {
		output.RLock()
		defer output.RUnlock()
		if output.current != id {
			return
		}
		text := C.CString(line)
		C.bydlo_call_log(log, text)
		C.free(unsafe.Pointer(text))
	})
	instance, err := start(int(engine), C.GoString(config), int(tunFd), lines, cancelled)
	if err != nil {
		lines.errorf("start: %v", err)
		if errors.Is(err, errInvalid) {
			return resultInvalid
		}
		return resultFailed
	}
	running = instance
	return resultOK
}

// bydlo_engines_stop closes the running engine and waits for it. Without one it does nothing.
//
//export bydlo_engines_stop
func bydlo_engines_stop() C.int32_t {
	access.Lock()
	defer access.Unlock()
	output.Lock()
	output.current++
	output.Unlock()
	if running == nil {
		return resultOK
	}
	err := guard(running.Close)
	running = nil
	if err != nil {
		return resultFailed
	}
	return resultOK
}

// bydlo_engines_version returns "name version" lines. The string lives as long as the library.
//
//export bydlo_engines_version
func bydlo_engines_version() *C.char {
	return version()
}

var version = sync.OnceValue(func() *C.char {
	names := map[string]string{
		"github.com/sagernet/sing-box":           "sing-box",
		"github.com/amnezia-vpn/amneziawg-go/v3": "amneziawg-go",
	}
	// Xray tags do not follow Go module versions, so go.mod holds a commit instead.
	lines := []string{"bydlo-abi 2", "xray v" + core.Version()}
	if info, ok := debug.ReadBuildInfo(); ok {
		for _, dep := range info.Deps {
			if name, known := names[dep.Path]; known {
				lines = append(lines, name+" "+dep.Version)
			}
		}
	}
	return C.CString(strings.Join(lines, "\n"))
})

var errInvalid = errors.New("invalid engine or TUN descriptor")

func start(engine int, config string, tunFd int, log logSink, cancelled func() bool) (instance io.Closer, err error) {
	if tunFd < noTun || engine == engineAmneziaWG && tunFd == noTun {
		return nil, errInvalid
	}
	err = guard(func() (err error) {
		switch engine {
		case engineSingBox:
			instance, err = startSingBox(config, tunFd, log, cancelled)
		case engineXray:
			instance, err = startXray(config, tunFd)
		case engineAmneziaWG:
			instance, err = startAmneziaWG(config, tunFd, log)
		case engineByeDPI:
			instance, err = startByeDPI(config, tunFd, log, cancelled)
		default:
			err = errInvalid
		}
		return err
	})
	if err != nil {
		return nil, err
	}
	return instance, nil
}

// guard turns a panic of an engine into an error: a panic must not cross into Rust.
func guard(run func() error) (err error) {
	defer func() {
		if reason := recover(); reason != nil {
			err = fmt.Errorf("panic: %v", reason)
		}
	}()
	return run()
}

func duplicate(fd int) (int, error) {
	return unix.FcntlInt(uintptr(fd), unix.F_DUPFD_CLOEXEC, 0)
}

func main() {}
