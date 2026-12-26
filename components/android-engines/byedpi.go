package main

// ByeDPI changes the first packets of a connection, so that a filter does not recognise it
// (ADR-0020). It is a SOCKS server, and sing-box passes the traffic of the TUN device to it.

/*
#include <stdlib.h>
int bydlo_byedpi(int argc, char **argv, int fd);
*/
import "C"

import (
	"encoding/json"
	"errors"
	"io"
	"sync/atomic"
	"unsafe"

	"golang.org/x/sys/unix"
)

// byeDPIConfig is what bydlo-core generates: the options of ByeDPI and the document of sing-box,
// whose first outbound gets the port.
type byeDPIConfig struct {
	Args []string       `json:"args"`
	Box  map[string]any `json:"box"`
}

type byeDPI struct {
	listener int
	port     int
	closing  atomic.Bool
	done     chan struct{}
}

func startByeDPI(config string, tunFd int, log logSink, cancelled func() bool) (io.Closer, error) {
	var input byeDPIConfig
	if err := json.Unmarshal([]byte(config), &input); err != nil {
		return nil, err
	}
	outbounds, _ := input.Box["outbounds"].([]any)
	if len(outbounds) == 0 {
		return nil, errInvalid
	}
	outbound, ok := outbounds[0].(map[string]any)
	if !ok || outbound["type"] != "socks" {
		return nil, errInvalid
	}
	proxy, err := serveByeDPI(input.Args, log)
	if err != nil {
		return nil, err
	}
	outbound["server_port"] = proxy.port
	document, err := json.Marshal(input.Box)
	if err != nil {
		proxy.Close()
		return nil, err
	}
	box, err := startSingBox(string(document), tunFd, log, cancelled)
	if err != nil {
		proxy.Close()
		return nil, err
	}
	return byeDPITunnel{box, proxy}, nil
}

type byeDPITunnel struct{ box, proxy io.Closer }

func (t byeDPITunnel) Close() error {
	return errors.Join(t.box.Close(), t.proxy.Close())
}

// serveByeDPI listens on a free port of 127.0.0.1. Connections wait in the queue of the socket
// until the C code accepts them, so the port can be used at once.
func serveByeDPI(args []string, log logSink) (*byeDPI, error) {
	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_STREAM|unix.SOCK_NONBLOCK|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	if err := unix.Bind(fd, &unix.SockaddrInet4{Addr: [4]byte{127, 0, 0, 1}}); err != nil {
		unix.Close(fd)
		return nil, err
	}
	if err := unix.Listen(fd, 128); err != nil {
		unix.Close(fd)
		return nil, err
	}
	name, err := unix.Getsockname(fd)
	if err != nil {
		unix.Close(fd)
		return nil, err
	}
	address, ok := name.(*unix.SockaddrInet4)
	if !ok {
		unix.Close(fd)
		return nil, errInvalid
	}
	// The C code closes fd. This copy stays valid for the shutdown.
	listener, err := duplicate(fd)
	if err != nil {
		unix.Close(fd)
		return nil, err
	}
	proxy := &byeDPI{listener: listener, port: address.Port, done: make(chan struct{})}
	go func() {
		defer close(proxy.done)
		// The C code keeps pointers into the arguments while it runs.
		values := append([]string{"byedpi"}, args...)
		size := C.size_t(unsafe.Sizeof((*C.char)(nil)))
		memory := C.calloc(C.size_t(len(values)+1), size)
		argv := unsafe.Slice((**C.char)(memory), len(values)+1)
		for i, value := range values {
			argv[i] = C.CString(value)
		}
		C.bydlo_byedpi(C.int(len(values)), &argv[0], C.int(fd))
		for _, value := range argv {
			C.free(unsafe.Pointer(value))
		}
		C.free(memory)
		if !proxy.closing.Load() {
			log("stopped")
		}
	}()
	return proxy, nil
}

// interrupt ends the event loop, which returns when its listening socket is shut down.
func (p *byeDPI) interrupt() error { return unix.Shutdown(p.listener, unix.SHUT_RDWR) }

func (p *byeDPI) Close() error {
	p.closing.Store(true)
	// After a failure the loop has already ended, and this error does not matter.
	_ = p.interrupt()
	<-p.done
	return unix.Close(p.listener)
}
