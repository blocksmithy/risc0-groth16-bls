package keys

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

func setStallTimeout(t *testing.T, d time.Duration) {
	t.Helper()
	old := downloadStallTimeout
	downloadStallTimeout = d
	t.Cleanup(func() { downloadStallTimeout = old })
}

func assertNoFiles(t *testing.T, dst string) {
	t.Helper()
	for _, p := range []string{dst, dst + ".part"} {
		if _, err := os.Stat(p); !os.IsNotExist(err) {
			t.Errorf("%s exists after a failed download (stat err %v)", p, err)
		}
	}
}

// A slow but steady download takes several stall timeouts in total and must still complete: there is
// no cap on the total time (the old 30-minute client timeout failed the ~2 GB proving key on links
// below about 1.1 MB/s).
func TestDownloadSlowButSteadyCompletes(t *testing.T) {
	setStallTimeout(t, 300*time.Millisecond)
	payload := bytes.Repeat([]byte("0123456789abcdef"), 4096) // 64 KiB
	const chunks = 16
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Length", strconv.Itoa(len(payload)))
		step := len(payload) / chunks
		for i := 0; i < chunks; i++ {
			_, _ = w.Write(payload[i*step : (i+1)*step])
			w.(http.Flusher).Flush()
			time.Sleep(80 * time.Millisecond) // 16 x 80 ms: about 4 stall timeouts in total
		}
	}))
	defer srv.Close()

	dst := filepath.Join(t.TempDir(), "pk.bin")
	start := time.Now()
	if err := download(srv.URL, dst); err != nil {
		t.Fatalf("steady download failed: %v", err)
	}
	if el := time.Since(start); el < 3*downloadStallTimeout {
		t.Fatalf("download took %s; the test needs it to outlast several stall timeouts", el)
	}
	got, err := os.ReadFile(dst)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatalf("downloaded %d bytes, want the %d-byte payload", len(got), len(payload))
	}
	if _, err := os.Stat(dst + ".part"); !os.IsNotExist(err) {
		t.Errorf(".part file left behind (stat err %v)", err)
	}
}

// A body that stops arriving is aborted after the stall timeout, and nothing is left on disk.
func TestDownloadStalledBodyAborts(t *testing.T) {
	setStallTimeout(t, 200*time.Millisecond)
	release := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Length", "4096")
		_, _ = w.Write(make([]byte, 100))
		w.(http.Flusher).Flush()
		select { // hang mid-body until the client gives up (or, if it never does, for 3 s)
		case <-r.Context().Done():
		case <-release:
		case <-time.After(3 * time.Second):
		}
	}))
	defer srv.Close()
	defer close(release)

	dst := filepath.Join(t.TempDir(), "pk.bin")
	start := time.Now()
	err := download(srv.URL, dst)
	if err == nil || !strings.Contains(err.Error(), "download stalled") {
		t.Fatalf("want a stall error, got %v", err)
	}
	if el := time.Since(start); el > 2*time.Second {
		t.Fatalf("stall detected only after %s", el)
	}
	assertNoFiles(t, dst)
}

// A server that never sends a response is aborted after the stall timeout as well.
func TestDownloadNoResponseAborts(t *testing.T) {
	setStallTimeout(t, 200*time.Millisecond)
	release := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select { // never answer
		case <-r.Context().Done():
		case <-release:
		case <-time.After(3 * time.Second):
		}
	}))
	defer srv.Close()
	defer close(release)

	dst := filepath.Join(t.TempDir(), "pk.bin")
	start := time.Now()
	err := download(srv.URL, dst)
	if err == nil || !strings.Contains(err.Error(), "download stalled") {
		t.Fatalf("want a stall error, got %v", err)
	}
	if el := time.Since(start); el > 2*time.Second {
		t.Fatalf("stall detected only after %s", el)
	}
	assertNoFiles(t, dst)
}

// A non-200 answer is still an error, without a stall.
func TestDownloadHTTPErrorStatus(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "gone", http.StatusNotFound)
	}))
	defer srv.Close()

	dst := filepath.Join(t.TempDir(), "pk.bin")
	err := download(srv.URL, dst)
	if err == nil || !strings.Contains(err.Error(), "404") {
		t.Fatalf("want a 404 error, got %v", err)
	}
	assertNoFiles(t, dst)
}
