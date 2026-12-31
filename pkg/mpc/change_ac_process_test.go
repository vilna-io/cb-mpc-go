package mpc

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"testing"
)

// changeACChildEnv names the configuration file of a child process; the test
// binary re-executed with it set runs one party of a change of access
// structure and exits.
const changeACChildEnv = "CB_MPC_GO_CHANGE_AC_CHILD_CONFIG"

// maxRelayFrame bounds a relayed message so that a corrupt length cannot make
// a reader allocate without limit.
const maxRelayFrame = 1 << 20

type changeACChildConfig struct {
	Scheme      string   `json:"scheme"`
	Self        int      `json:"self"`
	PartyNames  []string `json:"party_names"`
	OldLeaves   []string `json:"old_leaves"`
	Quorum      []string `json:"quorum"`
	Threshold   int      `json:"threshold"`
	RouterAddr  string   `json:"router_addr"`
	OldBlobPath string   `json:"old_blob_path,omitempty"`
	BlobPath    string   `json:"blob_path"`
	ResultPath  string   `json:"result_path"`
}

// changeACChildResult carries only public values; the new blob goes to
// BlobPath.
type changeACChildResult struct {
	SID       []byte `json:"sid"`
	PublicKey []byte `json:"public_key"`
	Error     string `json:"error,omitempty"`
}

func TestChangeACAcrossProcesses(t *testing.T) {
	if testing.Short() {
		t.Skip("starts one OS process per party; skipped under -short")
	}
	forEachChangeACScheme(t, func(t *testing.T, s changeACScheme) {
		names := scopedNames("change-ac/processes/"+s.name, "a", "b", "c", "n")
		a, b, c, n := names[0], names[1], names[2], names[3]
		oldLeaves := []string{a, b, c}
		oldBlobs, publicKey := changeACDKG(t, s, oldLeaves, thresholdOf(2, oldLeaves...))

		jobNames := []string{a, b, n}
		quorum := []string{a, b}
		dir := t.TempDir()
		router := startRelayRouter(t, len(jobNames))

		ctx := testContext(t)
		outputs := make([]bytes.Buffer, len(jobNames))
		cmds := make([]*exec.Cmd, len(jobNames))
		waited := make([]bool, len(jobNames))
		// Registered after t.TempDir, so it runs first: no child is still
		// running when the directory is removed.
		t.Cleanup(func() {
			for i, cmd := range cmds {
				if cmd != nil && !waited[i] {
					_ = cmd.Process.Kill()
					_ = cmd.Wait()
				}
			}
		})
		configs := make([]changeACChildConfig, len(jobNames))
		for i, name := range jobNames {
			configs[i] = changeACChildConfig{
				Scheme:     s.name,
				Self:       i,
				PartyNames: jobNames,
				OldLeaves:  oldLeaves,
				Quorum:     quorum,
				Threshold:  2,
				RouterAddr: router,
				BlobPath:   filepath.Join(dir, fmt.Sprintf("party-%d.blob", i)),
				ResultPath: filepath.Join(dir, fmt.Sprintf("party-%d.json", i)),
			}
			if blob := oldBlobs[name]; blob != nil {
				configs[i].OldBlobPath = filepath.Join(dir, fmt.Sprintf("party-%d.old.blob", i))
				writePrivateFile(t, configs[i].OldBlobPath, blob)
			}
			encoded, err := json.Marshal(configs[i])
			if err != nil {
				t.Fatal(err)
			}
			configPath := filepath.Join(dir, fmt.Sprintf("party-%d.config.json", i))
			writePrivateFile(t, configPath, encoded)

			cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestChangeACProcessChild$", "-test.count=1")
			cmd.Env = append(os.Environ(), changeACChildEnv+"="+configPath)
			cmd.Stdout = &outputs[i]
			cmd.Stderr = &outputs[i]
			if err := cmd.Start(); err != nil {
				t.Fatalf("start party %d: %v", i, err)
			}
			cmds[i] = cmd
		}
		for i, cmd := range cmds {
			err := cmd.Wait()
			waited[i] = true
			if err != nil {
				t.Fatalf("party %d process: %v\n%s", i, err, outputs[i].String())
			}
		}

		results := make([]partyResult, len(jobNames))
		for i, config := range configs {
			var result changeACChildResult
			encoded, err := os.ReadFile(config.ResultPath)
			if err != nil {
				t.Fatalf("party %d result: %v\n%s", i, err, outputs[i].String())
			}
			if err := json.Unmarshal(encoded, &result); err != nil {
				t.Fatalf("party %d result: %v", i, err)
			}
			if result.Error != "" {
				t.Fatalf("party %d: %s", i, result.Error)
			}
			blob, err := os.ReadFile(config.BlobPath)
			if err != nil {
				t.Fatalf("party %d blob: %v", i, err)
			}
			if !bytes.Equal(result.PublicKey, publicKey) {
				t.Fatalf("party %d reported a different public key", i)
			}
			results[i] = partyResult{blob: blob, sid: result.SID}
		}
		newBlobs := requireChanged(t, s, results, jobNames, jobNames, publicKey)
		requireSignsWithEverySet(t, s, publicKey, thresholdOf(2, jobNames...), subsetsOfSize(jobNames, 2), newBlobs)
	})
}

// TestChangeACProcessChild is one party of TestChangeACAcrossProcesses.
func TestChangeACProcessChild(t *testing.T) {
	configPath := os.Getenv(changeACChildEnv)
	if configPath == "" {
		t.Skip("runs only as a child process of TestChangeACAcrossProcesses")
	}
	var config changeACChildConfig
	encoded, err := os.ReadFile(configPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(encoded, &config); err != nil {
		t.Fatal(err)
	}
	var scheme *changeACScheme
	for _, s := range changeACSchemes() {
		if s.name == config.Scheme {
			scheme = &s
		}
	}
	if scheme == nil {
		t.Fatalf("unknown scheme %q", config.Scheme)
	}
	var oldBlob []byte
	if config.OldBlobPath != "" {
		if oldBlob, err = os.ReadFile(config.OldBlobPath); err != nil {
			t.Fatal(err)
		}
	}

	transport, err := dialRelayRouter(config.RouterAddr, config.Self, len(config.PartyNames))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = transport.Close() }()

	job := JobMP{Self: config.Self, PartyNames: config.PartyNames, Transport: transport}
	oldAccess := thresholdOf(config.Threshold, config.OldLeaves...)
	newAccess := thresholdOf(config.Threshold, config.PartyNames...)
	blob, sid, err := scheme.changeAC(testContext(t), job, scheme.curve, oldBlob, oldAccess, newAccess, config.Quorum)

	result := changeACChildResult{SID: sid}
	if err != nil {
		result.Error = err.Error()
	} else {
		writePrivateFile(t, config.BlobPath, blob)
		if result.PublicKey, err = scheme.publicKey(blob); err != nil {
			result.Error = err.Error()
		}
	}
	encoded, err = json.Marshal(result)
	if err != nil {
		t.Fatal(err)
	}
	writePrivateFile(t, config.ResultPath, encoded)
}

func writePrivateFile(t *testing.T, path string, data []byte) {
	t.Helper()
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
}

// startRelayRouter listens on loopback for parties parties. Each connects,
// sends its index, then sends frames (recipient, length, bytes); the router
// forwards each as (sender, length, bytes) once every party has connected.
func startRelayRouter(t *testing.T, parties int) string {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	conns := make([]net.Conn, parties)
	writeLocks := make([]sync.Mutex, parties)
	var wg sync.WaitGroup
	t.Cleanup(func() {
		_ = listener.Close()
		mu.Lock()
		for _, conn := range conns {
			if conn != nil {
				_ = conn.Close()
			}
		}
		mu.Unlock()
		wg.Wait()
	})

	wg.Add(1)
	go func() {
		defer wg.Done()
		for range parties {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			var hello [4]byte
			if _, err := io.ReadFull(conn, hello[:]); err != nil {
				_ = conn.Close()
				return
			}
			self := int(binary.BigEndian.Uint32(hello[:]))
			mu.Lock()
			if self >= parties || conns[self] != nil {
				mu.Unlock()
				_ = conn.Close()
				return
			}
			conns[self] = conn
			mu.Unlock()
		}
		for from, conn := range conns {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for {
					to, msg, err := readRelayFrame(conn)
					if err != nil || to >= parties || to == from {
						return
					}
					// A recipient that has already exited no longer needs
					// its messages.
					writeLocks[to].Lock()
					_ = writeRelayFrame(conns[to], from, msg)
					writeLocks[to].Unlock()
				}
			}()
		}
	}()
	return listener.Addr().String()
}

func readRelayFrame(r io.Reader) (int, []byte, error) {
	var header [8]byte
	if _, err := io.ReadFull(r, header[:]); err != nil {
		return 0, nil, err
	}
	length := binary.BigEndian.Uint32(header[4:])
	if length > maxRelayFrame {
		return 0, nil, fmt.Errorf("relay frame of %d bytes exceeds the limit", length)
	}
	msg := make([]byte, length)
	if _, err := io.ReadFull(r, msg); err != nil {
		return 0, nil, err
	}
	return int(binary.BigEndian.Uint32(header[:4])), msg, nil
}

func writeRelayFrame(w io.Writer, party int, msg []byte) error {
	frame := make([]byte, 8+len(msg))
	binary.BigEndian.PutUint32(frame[:4], uint32(party))
	binary.BigEndian.PutUint32(frame[4:8], uint32(len(msg)))
	copy(frame[8:], msg)
	_, err := w.Write(frame)
	return err
}

// tcpRelayTransport is a child's connection to the router.
type tcpRelayTransport struct {
	conn    net.Conn
	writeMu sync.Mutex

	mu      sync.Mutex
	cond    *sync.Cond
	queues  [][][]byte
	readErr error
}

func dialRelayRouter(addr string, self, parties int) (*tcpRelayTransport, error) {
	conn, err := net.Dial("tcp", addr)
	if err != nil {
		return nil, err
	}
	var hello [4]byte
	binary.BigEndian.PutUint32(hello[:], uint32(self))
	if _, err := conn.Write(hello[:]); err != nil {
		_ = conn.Close()
		return nil, err
	}
	tr := &tcpRelayTransport{conn: conn, queues: make([][][]byte, parties)}
	tr.cond = sync.NewCond(&tr.mu)
	go tr.readLoop()
	return tr, nil
}

func (tr *tcpRelayTransport) readLoop() {
	for {
		from, msg, err := readRelayFrame(tr.conn)
		tr.mu.Lock()
		if err == nil && (from < 0 || from >= len(tr.queues)) {
			err = fmt.Errorf("relay frame from unknown party %d", from)
		}
		if err != nil {
			tr.readErr = err
			tr.mu.Unlock()
			tr.cond.Broadcast()
			return
		}
		tr.queues[from] = append(tr.queues[from], msg)
		tr.mu.Unlock()
		tr.cond.Broadcast()
	}
}

func (tr *tcpRelayTransport) Send(_ context.Context, toParty int, msg []byte) error {
	tr.writeMu.Lock()
	defer tr.writeMu.Unlock()
	return writeRelayFrame(tr.conn, toParty, msg)
}

func (tr *tcpRelayTransport) Receive(ctx context.Context, fromParty int) ([]byte, error) {
	if fromParty < 0 || fromParty >= len(tr.queues) {
		return nil, fmt.Errorf("invalid party index %d", fromParty)
	}
	stop := context.AfterFunc(ctx, func() {
		tr.mu.Lock()
		tr.cond.Broadcast()
		tr.mu.Unlock()
	})
	defer stop()
	tr.mu.Lock()
	defer tr.mu.Unlock()
	for len(tr.queues[fromParty]) == 0 {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if tr.readErr != nil {
			return nil, tr.readErr
		}
		tr.cond.Wait()
	}
	msg := tr.queues[fromParty][0]
	tr.queues[fromParty] = tr.queues[fromParty][1:]
	return msg, nil
}

func (tr *tcpRelayTransport) ReceiveAll(ctx context.Context, fromParties []int) ([][]byte, error) {
	msgs := make([][]byte, len(fromParties))
	for i, from := range fromParties {
		msg, err := tr.Receive(ctx, from)
		if err != nil {
			return nil, err
		}
		msgs[i] = msg
	}
	return msgs, nil
}

func (tr *tcpRelayTransport) Close() error {
	return tr.conn.Close()
}
