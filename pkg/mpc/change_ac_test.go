package mpc

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"errors"
	"sync"
	"testing"
	"time"

	secp256k1 "github.com/decred/dcrd/dcrec/secp256k1/v4"
	secp256k1ecdsa "github.com/decred/dcrd/dcrec/secp256k1/v4/ecdsa"

	cinterop "github.com/coinbase/cb-mpc-go/internal/cgo"
	"github.com/coinbase/cb-mpc-go/pkg/mpctest"
)

// failingRunTimeout bounds runs in which a party is expected to fail: the
// library does not tell its peers, so they wait until the deadline.
const failingRunTimeout = 3 * time.Second

// changeACScheme binds the change of access structure tests to one signature scheme.
type changeACScheme struct {
	name      string
	curve     Curve
	dkg       func(ctx context.Context, job JobMP, curve Curve, sidIn []byte, access *AccessStructure, quorumPartyNames []string) ([]byte, []byte, error)
	changeAC  func(ctx context.Context, job JobMP, curve Curve, oldACKeyBlob []byte, oldAccess, newAccess *AccessStructure, quorumPartyNames []string) ([]byte, []byte, error)
	publicKey func(keyBlob []byte) ([]byte, error)
	signAC    func(ctx context.Context, job JobMP, acKeyBlob []byte, access *AccessStructure, msg []byte, sigReceiver int) ([]byte, error)
	// message returns the input signAC expects for the test message.
	message func(msg []byte) []byte
	verify  func(publicKey, msg, sig []byte) bool
}

func changeACSchemes() []changeACScheme {
	return []changeACScheme{
		{
			name:      "ecdsa",
			curve:     CurveSecp256k1,
			dkg:       ECDSAMPDKGAC,
			changeAC:  ECDSAMPChangeAC,
			publicKey: ECDSAMPGetPublicKeyCompressed,
			signAC:    ECDSAMPSignAC,
			message: func(msg []byte) []byte {
				digest := sha256.Sum256(msg)
				return digest[:]
			},
			verify: verifySecp256k1ECDSA,
		},
		{
			name:      "eddsa",
			curve:     CurveEd25519,
			dkg:       EdDSAMPDKGAC,
			changeAC:  EdDSAMPChangeAC,
			publicKey: EdDSAMPGetPublicKeyCompressed,
			signAC:    EdDSAMPSignAC,
			message:   func(msg []byte) []byte { return msg },
			verify: func(publicKey, msg, sig []byte) bool {
				return len(publicKey) == ed25519.PublicKeySize && ed25519.Verify(ed25519.PublicKey(publicKey), msg, sig)
			},
		},
	}
}

func forEachChangeACScheme(t *testing.T, fn func(t *testing.T, s changeACScheme)) {
	t.Helper()
	for _, s := range changeACSchemes() {
		t.Run(s.name, func(t *testing.T) { fn(t, s) })
	}
}

func verifySecp256k1ECDSA(publicKeyCompressed, msgHash, sigDER []byte) bool {
	publicKey, err := secp256k1.ParsePubKey(publicKeyCompressed)
	if err != nil {
		return false
	}
	signature, err := secp256k1ecdsa.ParseDERSignature(sigDER)
	if err != nil {
		return false
	}
	return signature.Verify(msgHash, publicKey)
}

// countingTransport counts the messages a party sends.
type countingTransport struct {
	*mpctest.MockTransport
	mu   sync.Mutex
	sent int
}

func (c *countingTransport) Send(ctx context.Context, toParty int, msg []byte) error {
	c.mu.Lock()
	c.sent++
	c.mu.Unlock()
	return c.MockTransport.Send(ctx, toParty, msg)
}

// partyResult is one party's outcome of a protocol run.
type partyResult struct {
	blob []byte
	sid  []byte
	err  error
}

// runParties runs fn for every party of partyNames concurrently on a fresh
// counting mock network and returns each party's result without failing the test.
func runParties(t *testing.T, ctx context.Context, partyNames []string, fn func(ctx context.Context, job JobMP) partyResult) ([]partyResult, []*countingTransport) {
	t.Helper()
	sessions := mpctest.NewMockNetwork(len(partyNames))
	t.Cleanup(func() { closeMockSessions(t, sessions) })
	transports := make([]*countingTransport, len(sessions))
	for i, session := range sessions {
		transports[i] = &countingTransport{MockTransport: session}
	}
	results := make([]partyResult, len(partyNames))
	var wg sync.WaitGroup
	for i := range partyNames {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			job := JobMP{Self: idx, PartyNames: append([]string(nil), partyNames...), Transport: transports[idx]}
			results[idx] = fn(ctx, job)
		}(i)
	}
	wg.Wait()
	return results, transports
}

func failingRunContext(t *testing.T) context.Context {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), failingRunTimeout)
	t.Cleanup(cancel)
	return ctx
}

// changeACDKG generates a key under access with every leaf in the quorum and
// returns the blobs by party name and the public key.
func changeACDKG(t *testing.T, s changeACScheme, partyNames []string, access *AccessStructure) (map[string][]byte, []byte) {
	t.Helper()
	results, _ := runParties(t, testContext(t), partyNames, func(ctx context.Context, job JobMP) partyResult {
		blob, sid, err := s.dkg(ctx, job, s.curve, nil, access, partyNames)
		return partyResult{blob: blob, sid: sid, err: err}
	})
	blobs := make(map[string][]byte, len(partyNames))
	publicKeys := make([][]byte, len(partyNames))
	for i, result := range results {
		if result.err != nil {
			t.Fatalf("dkg party %d: %v", i, result.err)
		}
		publicKey, err := s.publicKey(result.blob)
		if err != nil {
			t.Fatalf("dkg party %d public key: %v", i, err)
		}
		blobs[partyNames[i]] = result.blob
		publicKeys[i] = publicKey
	}
	return blobs, requireAllEqualNonEmptyBytes(t, "dkg public key", publicKeys)
}

// runChangeAC runs the change with each party of jobNames passing
// oldBlobs[name] (nil when absent from the map).
func runChangeAC(t *testing.T, ctx context.Context, s changeACScheme, oldAccess, newAccess *AccessStructure, quorumPartyNames, jobNames []string, oldBlobs map[string][]byte) ([]partyResult, []*countingTransport) {
	t.Helper()
	return runParties(t, ctx, jobNames, func(ctx context.Context, job JobMP) partyResult {
		blob, sid, err := s.changeAC(ctx, job, s.curve, oldBlobs[job.PartyNames[job.Self]], oldAccess, newAccess, quorumPartyNames)
		return partyResult{blob: blob, sid: sid, err: err}
	})
}

// requireChanged checks a successful change: every party of jobNames succeeds
// with the same non-empty sid, exactly the leaves of the new structure get a
// blob, and each blob carries the old public key. It returns the new blobs by
// party name.
func requireChanged(t *testing.T, s changeACScheme, results []partyResult, jobNames, newLeaves []string, publicKey []byte) map[string][]byte {
	t.Helper()
	isNewLeaf := make(map[string]bool, len(newLeaves))
	for _, name := range newLeaves {
		isNewLeaf[name] = true
	}
	sids := make([][]byte, len(results))
	newBlobs := make(map[string][]byte, len(newLeaves))
	for i, result := range results {
		if result.err != nil {
			t.Fatalf("change ac party %d: %v", i, result.err)
		}
		sids[i] = result.sid
		if !isNewLeaf[jobNames[i]] {
			if result.blob != nil {
				t.Fatalf("party %d is not in the new structure but got a %d-byte blob", i, len(result.blob))
			}
			continue
		}
		if len(result.blob) == 0 {
			t.Fatalf("party %d of the new structure got no blob", i)
		}
		gotPublicKey, err := s.publicKey(result.blob)
		if err != nil {
			t.Fatalf("party %d new blob public key: %v", i, err)
		}
		if !bytes.Equal(gotPublicKey, publicKey) {
			t.Fatalf("party %d new blob carries a different public key", i)
		}
		newBlobs[jobNames[i]] = result.blob
	}
	if len(newBlobs) != len(newLeaves) {
		t.Fatalf("got %d new blobs, want one for each of the %d new leaves", len(newBlobs), len(newLeaves))
	}
	requireAllEqualNonEmptyBytes(t, "change ac sid", sids)
	return newBlobs
}

// runSign runs a signing session of signers with their blobs and returns
// each signer's result; the signature is the receiver's (index 0) blob.
func runSign(t *testing.T, ctx context.Context, s changeACScheme, access *AccessStructure, signers []string, blobs map[string][]byte) []partyResult {
	t.Helper()
	input := s.message(changeACTestMessage)
	results, _ := runParties(t, ctx, signers, func(ctx context.Context, job JobMP) partyResult {
		sig, err := s.signAC(ctx, job, blobs[job.PartyNames[job.Self]], access, input, 0)
		return partyResult{blob: sig, err: err}
	})
	return results
}

var changeACTestMessage = []byte("change of access structure")

// signVerifies reports whether every signer succeeded and the receiver's
// signature verifies under publicKey.
func signVerifies(t *testing.T, ctx context.Context, s changeACScheme, publicKey []byte, access *AccessStructure, signers []string, blobs map[string][]byte) bool {
	t.Helper()
	results := runSign(t, ctx, s, access, signers, blobs)
	for _, result := range results {
		if result.err != nil {
			return false
		}
	}
	return s.verify(publicKey, s.message(changeACTestMessage), results[0].blob)
}

func requireSignsWithEverySet(t *testing.T, s changeACScheme, publicKey []byte, access *AccessStructure, signingSets [][]string, blobs map[string][]byte) {
	t.Helper()
	for _, signers := range signingSets {
		if !signVerifies(t, testContext(t), s, publicKey, access, signers, blobs) {
			t.Fatalf("signing set %v did not produce a signature valid under the old public key", signers)
		}
	}
}

func requireBadArgument(t *testing.T, label string, err error) {
	t.Helper()
	var statusErr *cinterop.StatusError
	if !errors.As(err, &statusErr) || statusErr.Code != cinterop.ErrorCodeBadArgument {
		t.Fatalf("%s: want the library's bad-argument error, got %v", label, err)
	}
	if !errors.Is(err, ErrInvalidParameter) {
		t.Fatalf("%s: want ErrInvalidParameter, got %v", label, err)
	}
}

func thresholdOf(k int, leaves ...string) *AccessStructure {
	nodes := make([]AccessStructureNode, 0, len(leaves)+1)
	children := make([]int, 0, len(leaves))
	for i, name := range leaves {
		nodes = append(nodes, AccessStructureNode{Type: AccessNodeLeaf, LeafName: name})
		children = append(children, i)
	}
	nodes = append(nodes, AccessStructureNode{Type: AccessNodeThreshold, ThresholdK: k, Children: children})
	return &AccessStructure{Nodes: nodes, Root: len(nodes) - 1}
}

// requiredAndOneOf builds "required AND 1 of {first, second}".
func requiredAndOneOf(required, first, second string) *AccessStructure {
	return &AccessStructure{
		Nodes: []AccessStructureNode{
			{Type: AccessNodeLeaf, LeafName: required},
			{Type: AccessNodeLeaf, LeafName: first},
			{Type: AccessNodeLeaf, LeafName: second},
			{Type: AccessNodeThreshold, ThresholdK: 1, Children: []int{1, 2}},
			{Type: AccessNodeAnd, Children: []int{0, 3}},
		},
		Root: 4,
	}
}

// subsetsOfSize lists every k-element subset of names in order.
func subsetsOfSize(names []string, k int) [][]string {
	if k == 0 {
		return [][]string{nil}
	}
	if len(names) < k {
		return nil
	}
	var out [][]string
	for _, rest := range subsetsOfSize(names[1:], k-1) {
		out = append(out, append([]string{names[0]}, rest...))
	}
	return append(out, subsetsOfSize(names[1:], k)...)
}

func TestECDSAMPChangeACReplacesOneOfThree(t *testing.T) {
	forEachChangeACScheme(t, func(t *testing.T, s changeACScheme) {
		names := scopedNames("change-ac/one-of-three/"+s.name, "a", "b", "c", "n")
		a, b, c, n := names[0], names[1], names[2], names[3]
		oldAccess := thresholdOf(2, a, b, c)
		oldBlobs, publicKey := changeACDKG(t, s, []string{a, b, c}, oldAccess)

		newAccess := thresholdOf(2, a, b, n)
		quorum := []string{a, b}
		jobNames := []string{a, b, n}
		delete(oldBlobs, c)
		results, _ := runChangeAC(t, testContext(t), s, oldAccess, newAccess, quorum, jobNames, oldBlobs)
		newBlobs := requireChanged(t, s, results, jobNames, jobNames, publicKey)
		requireSignsWithEverySet(t, s, publicKey, newAccess, subsetsOfSize(jobNames, 2), newBlobs)
	})
}

func TestECDSAMPChangeACReplacesTwoOfFive(t *testing.T) {
	forEachChangeACScheme(t, func(t *testing.T, s changeACScheme) {
		names := scopedNames("change-ac/two-of-five/"+s.name, "a", "b", "c", "d", "e", "n1", "n2")
		oldLeaves := names[:5]
		oldAccess := thresholdOf(3, oldLeaves...)
		oldBlobs, publicKey := changeACDKG(t, s, oldLeaves, oldAccess)

		newLeaves := []string{names[0], names[1], names[2], names[5], names[6]}
		newAccess := thresholdOf(3, newLeaves...)
		quorum := names[:3]
		delete(oldBlobs, names[3])
		delete(oldBlobs, names[4])
		results, _ := runChangeAC(t, testContext(t), s, oldAccess, newAccess, quorum, newLeaves, oldBlobs)
		newBlobs := requireChanged(t, s, results, newLeaves, newLeaves, publicKey)

		requireSignsWithEverySet(t, s, publicKey, newAccess, subsetsOfSize(newLeaves, 3), newBlobs)
	})
}

func TestECDSAMPChangeACRetiringQuorumMemberGetsNoBlob(t *testing.T) {
	forEachChangeACScheme(t, func(t *testing.T, s changeACScheme) {
		names := scopedNames("change-ac/retiring/"+s.name, "a", "b", "c", "n")
		a, b, c, n := names[0], names[1], names[2], names[3]
		oldAccess := thresholdOf(2, a, b, c)
		oldBlobs, publicKey := changeACDKG(t, s, []string{a, b, c}, oldAccess)

		// c drives the change with a and leaves; b is an old leaf outside the
		// quorum that stays and passes its blob.
		newLeaves := []string{a, b, n}
		newAccess := thresholdOf(2, newLeaves...)
		jobNames := []string{a, b, c, n}
		results, _ := runChangeAC(t, testContext(t), s, oldAccess, newAccess, []string{a, c}, jobNames, oldBlobs)
		newBlobs := requireChanged(t, s, results, jobNames, newLeaves, publicKey)

		requireSignsWithEverySet(t, s, publicKey, newAccess, subsetsOfSize(newLeaves, 2), newBlobs)
	})
}

func TestECDSAMPChangeACRequiredAndThreshold(t *testing.T) {
	forEachChangeACScheme(t, func(t *testing.T, s changeACScheme) {
		names := scopedNames("change-ac/required/"+s.name, "a", "b", "c", "n")
		a, b, c, n := names[0], names[1], names[2], names[3]
		oldAccess := requiredAndOneOf(a, b, c)
		oldBlobs, publicKey := changeACDKG(t, s, []string{a, b, c}, oldAccess)

		t.Run("replace optional leaf", func(t *testing.T) {
			newAccess := requiredAndOneOf(a, b, n)
			jobNames := []string{a, b, n}
			blobs := map[string][]byte{a: oldBlobs[a], b: oldBlobs[b]}
			results, _ := runChangeAC(t, testContext(t), s, oldAccess, newAccess, []string{a, b}, jobNames, blobs)
			newBlobs := requireChanged(t, s, results, jobNames, jobNames, publicKey)
			requireSignsWithEverySet(t, s, publicKey, newAccess, [][]string{{a, b}, {a, n}}, newBlobs)
		})

		t.Run("replace required leaf", func(t *testing.T) {
			newAccess := requiredAndOneOf(n, b, c)
			jobNames := []string{b, c, n}
			blobs := map[string][]byte{b: oldBlobs[b], c: oldBlobs[c]}
			results, transports := runChangeAC(t, failingRunContext(t), s, oldAccess, newAccess, []string{b, c}, jobNames, blobs)
			for i, result := range results {
				requireBadArgument(t, jobNames[i], result.err)
				if result.blob != nil || result.sid != nil {
					t.Fatalf("party %d got output from a failed change", i)
				}
				if transports[i].sent != 0 {
					t.Fatalf("party %d sent %d messages before failing", i, transports[i].sent)
				}
			}
		})
	})
}

func TestECDSAMPChangeACRejectsReusedName(t *testing.T) {
	forEachChangeACScheme(t, func(t *testing.T, s changeACScheme) {
		names := scopedNames("change-ac/reused-name/"+s.name, "a", "b", "c")
		a, b, c := names[0], names[1], names[2]
		access := thresholdOf(2, a, b, c)
		oldBlobs, _ := changeACDKG(t, s, names, access)

		// A new party takes the lost leaf c's name, so it is an old leaf of
		// the same structure without an old blob.
		blobs := map[string][]byte{a: oldBlobs[a], b: oldBlobs[b]}
		results, _ := runChangeAC(t, failingRunContext(t), s, access, access, []string{a, b}, names, blobs)
		requireBadArgument(t, "party reusing the lost name", results[2].err)
		if results[2].blob != nil || results[2].sid != nil {
			t.Fatal("party reusing the lost name got output from a rejected call")
		}
		// The quorum completes its side and returns success with new blobs:
		// a party's local success does not show that the change completed
		// for every party.
		for i, result := range results[:2] {
			if result.err != nil || len(result.blob) == 0 || len(result.sid) == 0 {
				t.Fatalf("quorum member %d: want local success with a blob and sid, got err %v", i, result.err)
			}
		}
	})
}

func TestECDSAMPChangeACOldAndNewSharesDoNotSign(t *testing.T) {
	forEachChangeACScheme(t, func(t *testing.T, s changeACScheme) {
		names := scopedNames("change-ac/old-and-new/"+s.name, "a", "b", "c", "n")
		a, b, c, n := names[0], names[1], names[2], names[3]
		oldAccess := thresholdOf(2, a, b, c)
		oldBlobs, publicKey := changeACDKG(t, s, []string{a, b, c}, oldAccess)

		newAccess := thresholdOf(2, a, b, n)
		jobNames := []string{a, b, n}
		results, _ := runChangeAC(t, testContext(t), s, oldAccess, newAccess, []string{a, b}, jobNames, map[string][]byte{a: oldBlobs[a], b: oldBlobs[b]})
		newBlobs := requireChanged(t, s, results, jobNames, jobNames, publicKey)

		// In each structure, the party whose blob belongs to the other
		// structure refuses locally and its peer waits until the deadline.
		mixed := map[string][]byte{a: oldBlobs[a], b: newBlobs[b]}
		for _, tc := range []struct {
			name     string
			access   *AccessStructure
			blobs    map[string][]byte
			refusing int
		}{
			{name: "old structure", access: oldAccess, blobs: oldBlobs, refusing: 1},
			{name: "new structure", access: newAccess, blobs: newBlobs, refusing: 0},
		} {
			t.Run(tc.name, func(t *testing.T) {
				signers := []string{a, b}
				if !signVerifies(t, testContext(t), s, publicKey, tc.access, signers, tc.blobs) {
					t.Fatal("the blobs of this structure did not produce a valid signature")
				}
				results := runSign(t, failingRunContext(t), s, tc.access, signers, mixed)
				for i, result := range results {
					if result.blob != nil {
						t.Fatalf("signer %d got a signature from a mixed set", i)
					}
					if i == tc.refusing {
						requireBadArgument(t, "signer with the other structure's blob", result.err)
						continue
					}
					if !errors.Is(result.err, ErrNetworkFailure) || !errors.Is(result.err, context.DeadlineExceeded) {
						t.Fatalf("signer %d: want a network failure at the deadline, got %v", i, result.err)
					}
				}
			})
		}
	})
}

func TestECDSAMPChangeACArguments(t *testing.T) {
	forEachChangeACScheme(t, func(t *testing.T, s changeACScheme) {
		names := scopedNames("change-ac/arguments/"+s.name, "a", "b", "c", "n")
		a, b, c, n := names[0], names[1], names[2], names[3]
		oldAccess := thresholdOf(2, a, b, c)
		oldBlobs, _ := changeACDKG(t, s, []string{a, b, c}, oldAccess)
		newAccess := thresholdOf(2, a, b, n)
		jobNames := []string{a, b, n}

		localCases := []struct {
			name      string
			quorum    []string
			oldAccess *AccessStructure
			newAccess *AccessStructure
		}{
			{name: "quorum name not in job", quorum: []string{a, c}, oldAccess: oldAccess, newAccess: newAccess},
			{name: "nil old access structure", quorum: []string{a, b}, newAccess: newAccess},
			{name: "nil new access structure", quorum: []string{a, b}, oldAccess: oldAccess},
		}
		for _, tc := range localCases {
			t.Run(tc.name, func(t *testing.T) {
				sessions := mpctest.NewMockNetwork(len(jobNames))
				t.Cleanup(func() { closeMockSessions(t, sessions) })
				job := JobMP{Self: 0, PartyNames: jobNames, Transport: sessions[0]}
				blob, sid, err := s.changeAC(testContext(t), job, s.curve, oldBlobs[a], tc.oldAccess, tc.newAccess, tc.quorum)
				if !errors.Is(err, ErrInvalidParameter) {
					t.Fatalf("want ErrInvalidParameter, got %v", err)
				}
				if blob != nil || sid != nil {
					t.Fatal("got output from a rejected call")
				}
			})
		}

		t.Run("old leaf passes no blob", func(t *testing.T) {
			blobs := map[string][]byte{b: oldBlobs[b]}
			results, _ := runChangeAC(t, failingRunContext(t), s, oldAccess, newAccess, []string{a, b}, jobNames, blobs)
			requireBadArgument(t, "old leaf without blob", results[0].err)
			for i, result := range results {
				if result.blob != nil {
					t.Fatalf("party %d got a blob from a run with an old leaf missing its blob", i)
				}
			}
		})
	})
}
