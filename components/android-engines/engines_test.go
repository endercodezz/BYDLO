package main

// Starts ByeDPI and sing-box, so only the e2e workflow runs these tests (ADR-0008). A server on
// 127.0.0.1 takes the place of a site: they check connections, not the bypass of a filter.

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"
	"time"
)

type presets struct {
	Args       []string
	Strategies []struct {
		ID   string
		Args []string
	}
}

func readPresets(t *testing.T) presets {
	t.Helper()
	if os.Getenv("BYDLO_E2E") != "1" || os.Getenv("GITHUB_ACTIONS") != "true" || os.Getenv("BYDLO_SAFE_DEV") != "" {
		t.Skip("engines are started only by the e2e workflow")
	}
	data, err := os.ReadFile("../../crates/bydlo-core/src/byedpi.json")
	if err != nil {
		t.Fatal(err)
	}
	var list presets
	if err := json.Unmarshal(data, &list); err != nil || len(list.Strategies) == 0 {
		t.Fatal("no strategies", err)
	}
	return list
}

func freePort(t *testing.T) int {
	t.Helper()
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	return listener.Addr().(*net.TCPAddr).Port
}

// document replaces the TUN device by a local proxy.
func document(t *testing.T, args []string, port int) string {
	t.Helper()
	text, err := json.Marshal(map[string]any{
		"args": args,
		"box": map[string]any{
			"log":       map[string]any{"disabled": true},
			"inbounds":  []any{map[string]any{"type": "mixed", "listen": "127.0.0.1", "listen_port": port}},
			"outbounds": []any{map[string]any{"type": "socks", "tag": "proxy", "server": "127.0.0.1"}},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	return string(text)
}

// through connects to address through the local proxy of sing-box.
func through(port int, address string) (net.Conn, error) {
	conn, err := net.DialTimeout("tcp4", fmt.Sprintf("127.0.0.1:%d", port), 5*time.Second)
	if err != nil {
		return nil, err
	}
	conn.SetDeadline(time.Now().Add(20 * time.Second))
	fmt.Fprintf(conn, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", address, address)
	reader := bufio.NewReader(conn)
	response, err := http.ReadResponse(reader, nil)
	if err != nil {
		conn.Close()
		return nil, err
	}
	if response.StatusCode != http.StatusOK || reader.Buffered() != 0 {
		conn.Close()
		return nil, errors.New(response.Status)
	}
	return conn, nil
}

// recorder keeps what the server read first.
type recorder struct {
	net.Listener
	mutex sync.Mutex
	first []byte
}
type recorded struct {
	net.Conn
	owner *recorder
}

func (r *recorder) Accept() (net.Conn, error) {
	conn, err := r.Listener.Accept()
	if err != nil {
		return nil, err
	}
	r.mutex.Lock()
	r.first = nil
	r.mutex.Unlock()
	return recorded{conn, r}, nil
}

func (r recorded) Read(buffer []byte) (int, error) {
	n, err := r.Conn.Read(buffer)
	r.owner.mutex.Lock()
	if len(r.owner.first) < 16 {
		r.owner.first = append(r.owner.first, buffer[:n]...)
	}
	r.owner.mutex.Unlock()
	return n, err
}

// splitRecord tells whether the ClientHello was divided into several TLS records.
func (r *recorder) splitRecord() bool {
	r.mutex.Lock()
	defer r.mutex.Unlock()
	if len(r.first) < 9 {
		return false
	}
	record := int(binary.BigEndian.Uint16(r.first[3:5]))
	hello := int(r.first[6])<<16 | int(binary.BigEndian.Uint16(r.first[7:9]))
	return record < hello+4
}

func site(t *testing.T) (*httptest.Server, *recorder) {
	t.Helper()
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		io.WriteString(w, strings.Repeat("bydlo", 100_000))
	}))
	recorder := &recorder{Listener: server.Listener}
	server.Listener = recorder
	server.StartTLS()
	t.Cleanup(server.Close)
	return server, recorder
}

func fetch(server *httptest.Server, port int) error {
	address := server.Listener.Addr().String()
	client := http.Client{Timeout: 20 * time.Second, Transport: &http.Transport{
		DisableKeepAlives: true,
		DialContext:       func(context.Context, string, string) (net.Conn, error) { return through(port, address) },
		// The certificate belongs to the test server.
		TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
	}}
	response, err := client.Get("https://blocked.example.com/")
	if err != nil {
		return err
	}
	defer response.Body.Close()
	body, err := io.ReadAll(response.Body)
	if err == nil && len(body) != 500_000 {
		err = fmt.Errorf("%d bytes", len(body))
	}
	return err
}

func TestByeDPIStrategies(t *testing.T) {
	list := readPresets(t)
	server, seen := site(t)
	// Twice: the C code keeps its state in globals.
	for round := range 2 {
		for _, strategy := range list.Strategies {
			t.Run(fmt.Sprintf("%s-%d", strategy.ID, round), func(t *testing.T) {
				var requests sync.WaitGroup
				lines := make(chan string, 16)
				port := freePort(t)
				args := append(append([]string{}, list.Args...), strategy.Args...)
				tunnel, err := start(engineByeDPI, document(t, args, port), noTun,
					func(line string) { lines <- line }, func() bool { return false })
				if err != nil {
					t.Fatal(err)
				}
				for range 8 {
					requests.Go(func() {
						if err := fetch(server, port); err != nil {
							t.Error(err)
						}
					})
				}
				requests.Wait()
				if err := fetch(server, port); err != nil {
					t.Error(err)
				}
				if split := seen.splitRecord(); split != (strategy.ID == "tlsrec") {
					t.Errorf("the ClientHello is divided into records: %v", split)
				}
				if err := tunnel.Close(); err != nil {
					t.Error(err)
				}
				select {
				case line := <-lines:
					t.Errorf("unexpected line: %s", line)
				default:
				}
				if _, err := net.Dial("tcp4", fmt.Sprintf("127.0.0.1:%d", port)); err == nil {
					t.Error("the proxy still listens")
				}
			})
		}
	}
}

func TestByeDPIFailures(t *testing.T) {
	list := readPresets(t)
	lines := make(chan string, 16)
	log := func(line string) { lines <- line }
	wait := func() {
		t.Helper()
		select {
		case line := <-lines:
			if line != "stopped" {
				t.Error(line)
			}
		case <-time.After(10 * time.Second):
			t.Fatal("the end of ByeDPI was not reported")
		}
	}
	// An option that ByeDPI refuses ends it at once.
	proxy, err := serveByeDPI([]string{"-s"}, log)
	if err != nil {
		t.Fatal(err)
	}
	wait()
	if err := proxy.Close(); err != nil {
		t.Error(err)
	}
	// It ends by itself while it runs.
	proxy, err = serveByeDPI(list.Args, log)
	if err != nil {
		t.Fatal(err)
	}
	time.Sleep(200 * time.Millisecond)
	if err := proxy.interrupt(); err != nil {
		t.Fatal(err)
	}
	wait()
	if err := proxy.Close(); err != nil {
		t.Error(err)
	}
	// Close directly after the start.
	for range 20 {
		proxy, err := serveByeDPI(list.Args, log)
		if err != nil {
			t.Fatal(err)
		}
		if err := proxy.Close(); err != nil {
			t.Error(err)
		}
	}
	if _, err := startByeDPI(`{"args":[],"box":{"outbounds":[{"type":"direct"}]}}`, noTun, log, nil); err == nil {
		t.Error("a document without the outbound was accepted")
	}
	if len(lines) != 0 {
		t.Error("unexpected line")
	}
}
