package mpc

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"testing"
)

// These tests play one hostile member H of the quorum that drives a change of
// access structure, a party given different inputs, or a network that replays
// an earlier run, and check what the honest parties can rely on. A run counts
// as agreed only if every party of the new structure returned a blob without
// error, all their sids are equal, and every minimal signing set of the new
// structure signs under the old public key. No case here may get as far as
// the signing step (see requireNotAgreed).

// relayRoute identifies the sender of a message: a party and one of its
// endpoints (a party driven by two executions has two), and the addressee.
type relayRoute struct {
	from, endpoint, to int
}

// relayHook sees every message before delivery, with its ordinal on the
// route, and returns the party to deliver it to, the bytes to deliver (nil
// drops it) and whether it altered, dropped, rerouted or replaced the
// message. It runs under the relay's lock.
type relayHook func(route relayRoute, ord int, msg []byte) (to int, deliver []byte, hit bool)

// hostileRelay is an in-memory network with a hook on every message. A
// message to a party is delivered to each of that party's endpoints.
type hostileRelay struct {
	mu        sync.Mutex
	cond      *sync.Cond
	endpoints []int
	hook      relayHook
	ords      map[relayRoute]int
	// hits counts the messages the hook acted on, in total and by sending
	// endpoint; hookPanic keeps a panic raised by the hook, which the run
	// reports as a test failure.
	hits           int
	hitsByEndpoint map[[2]int]int
	hookPanic      any
	// queues holds the undelivered messages by (recipient, endpoint, sender).
	queues map[[3]int][][]byte
}

func newHostileRelay(endpoints []int, hook relayHook) *hostileRelay {
	r := &hostileRelay{endpoints: endpoints, hook: hook, ords: map[relayRoute]int{}, hitsByEndpoint: map[[2]int]int{}, queues: map[[3]int][][]byte{}}
	r.cond = sync.NewCond(&r.mu)
	return r
}

func (r *hostileRelay) send(route relayRoute, msg []byte) error {
	if route.to < 0 || route.to >= len(r.endpoints) || route.to == route.from {
		return fmt.Errorf("relay: invalid recipient %d", route.to)
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	ord := r.ords[route]
	r.ords[route]++
	to, deliver := route.to, append([]byte(nil), msg...)
	if r.hook != nil {
		var hit, panicked bool
		func() {
			defer func() {
				if p := recover(); p != nil {
					r.hookPanic, panicked = p, true
				}
			}()
			to, deliver, hit = r.hook(route, ord, deliver)
		}()
		if panicked {
			return errors.New("relay: hook panicked")
		}
		if hit {
			r.hits++
			r.hitsByEndpoint[[2]int{route.from, route.endpoint}]++
		}
	}
	if deliver == nil {
		return nil
	}
	for endpoint := 0; endpoint < r.endpoints[to]; endpoint++ {
		key := [3]int{to, endpoint, route.from}
		r.queues[key] = append(r.queues[key], append([]byte(nil), deliver...))
	}
	r.cond.Broadcast()
	return nil
}

func (r *hostileRelay) receive(ctx context.Context, self, endpoint, from int) ([]byte, error) {
	if from < 0 || from >= len(r.endpoints) || from == self {
		return nil, fmt.Errorf("relay: invalid sender %d", from)
	}
	stop := context.AfterFunc(ctx, func() {
		r.mu.Lock()
		r.cond.Broadcast()
		r.mu.Unlock()
	})
	defer stop()
	r.mu.Lock()
	defer r.mu.Unlock()
	key := [3]int{self, endpoint, from}
	for len(r.queues[key]) == 0 {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		r.cond.Wait()
	}
	msg := r.queues[key][0]
	r.queues[key] = r.queues[key][1:]
	return msg, nil
}

// relayEndpoint is one execution's transport on a hostileRelay.
type relayEndpoint struct {
	relay          *hostileRelay
	self, endpoint int
}

func (e *relayEndpoint) Send(_ context.Context, toParty int, msg []byte) error {
	return e.relay.send(relayRoute{from: e.self, endpoint: e.endpoint, to: toParty}, msg)
}

func (e *relayEndpoint) Receive(ctx context.Context, fromParty int) ([]byte, error) {
	return e.relay.receive(ctx, e.self, e.endpoint, fromParty)
}

func (e *relayEndpoint) ReceiveAll(ctx context.Context, fromParties []int) ([][]byte, error) {
	msgs := make([][]byte, len(fromParties))
	for i, from := range fromParties {
		msg, err := e.Receive(ctx, from)
		if err != nil {
			return nil, err
		}
		msgs[i] = msg
	}
	return msgs, nil
}

func (e *relayEndpoint) Close() error { return nil }

// recordingHook delivers every message unchanged and keeps a copy by route.
type recordingHook struct {
	sent map[relayRoute][][]byte
}

func newRecordingHook() *recordingHook {
	return &recordingHook{sent: map[relayRoute][][]byte{}}
}

func (h *recordingHook) hook(route relayRoute, _ int, msg []byte) (int, []byte, bool) {
	h.sent[route] = append(h.sent[route], append([]byte(nil), msg...))
	return route.to, msg, false
}

// changeACInput is one party's arguments to the change.
type changeACInput struct {
	oldBlob              []byte
	oldAccess, newAccess *AccessStructure
	quorum               []string
}

// hostileFixture is a key and a change of its access structure in which every
// party of the job is a leaf of the new structure, the quorum is the first
// threshold-many of them, and the party at index hostile is a quorum member.
type hostileFixture struct {
	labels      []string
	jobNames    []string
	quorum      []string
	oldLeaves   []string
	oldAccess   *AccessStructure
	newAccess   *AccessStructure
	signingSets [][]string
	hostile     int
	oldBlobs    map[string][]byte
	publicKey   []byte
}

// forEachHostileFixture runs fn for both schemes over two changes: 2-of-3
// {a, b, c} to {a, b, n} with quorum {a, b}, and 3-of-5 {a, b, c, d, e} to
// {a, b, c, n1, n2} with quorum {a, b, c}. H is a.
func forEachHostileFixture(t *testing.T, scope string, fn func(t *testing.T, s changeACScheme, f *hostileFixture)) {
	t.Helper()
	forEachChangeACScheme(t, func(t *testing.T, s changeACScheme) {
		rules := []struct {
			name      string
			oldLabels []string
			newLabels []string
			k         int
		}{
			{name: "2-of-3", oldLabels: []string{"a", "b", "c"}, newLabels: []string{"a", "b", "n"}, k: 2},
			{name: "3-of-5", oldLabels: []string{"a", "b", "c", "d", "e"}, newLabels: []string{"a", "b", "c", "n1", "n2"}, k: 3},
		}
		for _, rule := range rules {
			t.Run(rule.name, func(t *testing.T) {
				scoped := func(labels []string) []string {
					return scopedNames("change-ac/hostile/"+scope+"/"+rule.name+"/"+s.name, labels...)
				}
				f := &hostileFixture{labels: rule.newLabels, jobNames: scoped(rule.newLabels), oldLeaves: scoped(rule.oldLabels), hostile: 0}
				f.quorum = f.jobNames[:rule.k]
				f.oldAccess = thresholdOf(rule.k, f.oldLeaves...)
				f.newAccess = thresholdOf(rule.k, f.jobNames...)
				f.signingSets = subsetsOfSize(f.jobNames, rule.k)
				f.oldBlobs, f.publicKey = changeACDKG(t, s, f.oldLeaves, f.oldAccess)
				fn(t, s, f)
			})
		}
	})
}

func (f *hostileFixture) input(party int) changeACInput {
	return changeACInput{oldBlob: f.oldBlobs[f.jobNames[party]], oldAccess: f.oldAccess, newAccess: f.newAccess, quorum: f.quorum}
}

// run starts one change execution per endpoint of every party on relay and
// returns the results by party and endpoint.
func (f *hostileFixture) run(t *testing.T, ctx context.Context, s changeACScheme, relay *hostileRelay, input func(party int) changeACInput) [][]partyResult {
	t.Helper()
	results := make([][]partyResult, len(f.jobNames))
	var wg sync.WaitGroup
	for party := range f.jobNames {
		results[party] = make([]partyResult, relay.endpoints[party])
		in := input(party)
		for endpoint := range results[party] {
			wg.Add(1)
			go func() {
				defer wg.Done()
				job := JobMP{Self: party, PartyNames: append([]string(nil), f.jobNames...), Transport: &relayEndpoint{relay: relay, self: party, endpoint: endpoint}}
				blob, sid, err := s.changeAC(ctx, job, s.curve, in.oldBlob, in.oldAccess, in.newAccess, in.quorum)
				results[party][endpoint] = partyResult{blob: blob, sid: sid, err: err}
			}()
		}
	}
	wg.Wait()

	// The relay returns no error on a valid route, so a network failure
	// other than a party's own deadline comes from the test, not the library.
	if relay.hookPanic != nil {
		t.Fatalf("relay hook panicked: %v", relay.hookPanic)
	}
	for party, partyResults := range results {
		for endpoint, result := range partyResults {
			if kind := errorKind(result.err); kind == "network-failure" || strings.HasPrefix(kind, "error: ") {
				t.Fatalf("party %s endpoint %d failed in the test harness: %v", f.labels[party], endpoint, result.err)
			}
		}
	}
	return results
}

// runSingle runs one execution per party on a relay with hook and returns
// the results and the number of messages the hook acted on.
func (f *hostileFixture) runSingle(t *testing.T, ctx context.Context, s changeACScheme, hook relayHook, input func(party int) changeACInput) ([]partyResult, int) {
	t.Helper()
	endpoints := make([]int, len(f.jobNames))
	for i := range endpoints {
		endpoints[i] = 1
	}
	relay := newHostileRelay(endpoints, hook)
	byEndpoint := f.run(t, ctx, s, relay, input)
	results := make([]partyResult, len(byEndpoint))
	for i, partyResults := range byEndpoint {
		results[i] = partyResults[0]
	}
	return results, relay.hits
}

func requireHookHits(t *testing.T, got, want int) {
	t.Helper()
	if got < want {
		t.Fatalf("the hook acted on %d messages, want at least %d", got, want)
	}
}

// agreementFailure is why a run does not pass the agreement check.
type agreementFailure string

const (
	partyFailed agreementFailure = "a party returned an error"
	sidsDiffer  agreementFailure = "sid values differ"
	// reachesSigning means every party succeeded with equal sids, so only
	// signing could still reject the run.
	reachesSigning agreementFailure = "every party succeeded with equal sids"
)

// agreementFailureOf applies the first two steps of the agreement check to
// results indexed like jobNames.
func agreementFailureOf(results []partyResult) agreementFailure {
	for _, result := range results {
		if result.err != nil || len(result.blob) == 0 || len(result.sid) == 0 {
			return partyFailed
		}
	}
	for _, result := range results[1:] {
		if !bytes.Equal(result.sid, results[0].sid) {
			return sidsDiffer
		}
	}
	return reachesSigning
}

// requireNotAgreed fails unless the agreement check rejects the run for want
// before the signing step, and if a party other than untrusted (-1 for none)
// holds a blob of a key other than the old one.
func (f *hostileFixture) requireNotAgreed(t *testing.T, s changeACScheme, results []partyResult, untrusted int, want agreementFailure) {
	t.Helper()
	for i, result := range results {
		if i == untrusted || result.blob == nil {
			continue
		}
		publicKey, err := s.publicKey(result.blob)
		if err != nil {
			t.Fatalf("party %s blob public key: %v", f.labels[i], err)
		}
		if !bytes.Equal(publicKey, f.publicKey) {
			t.Fatalf("party %s holds a blob of a different key", f.labels[i])
		}
	}
	if got := agreementFailureOf(results); got != want {
		t.Fatalf("agreement check: got %q, want %q: %s", got, want, f.describe(results))
	}
}

// requireRefused fails unless the party at index returned an error and no output.
func (f *hostileFixture) requireRefused(t *testing.T, results []partyResult, party int) {
	t.Helper()
	result := results[party]
	// A party that only ran out of time did not refuse anything.
	if result.err == nil || errors.Is(result.err, context.DeadlineExceeded) || result.blob != nil || result.sid != nil {
		t.Fatalf("party %s: want a refusal (an error other than its deadline) and no output, got %s", f.labels[party], f.describe(results))
	}
}

// describe summarizes the outcome of each party without any secret.
func (f *hostileFixture) describe(results []partyResult) string {
	parts := make([]string, len(results))
	for i, result := range results {
		parts[i] = fmt.Sprintf("%s=%s(blob=%t)", f.labels[i], errorKind(result.err), result.blob != nil)
	}
	return strings.Join(parts, " ")
}

func errorKind(err error) string {
	switch {
	case err == nil:
		return "ok"
	case errors.Is(err, context.DeadlineExceeded):
		return "deadline"
	case errors.Is(err, ErrInvalidParameter):
		return "invalid-parameter"
	case errors.Is(err, ErrInvalidKeyShare):
		return "invalid-key-share"
	case errors.Is(err, ErrInvalidData):
		return "invalid-data"
	case errors.Is(err, ErrProtocolFailure):
		return "protocol-failure"
	case errors.Is(err, ErrNetworkFailure):
		return "network-failure"
	default:
		return "error: " + err.Error()
	}
}

// hostileSendCounts records, from a clean run, how many messages H sends to
// each other party; the last one on a route is H's final message to that party.
func (f *hostileFixture) hostileSendCounts(t *testing.T, s changeACScheme) map[int]int {
	t.Helper()
	recorder := newRecordingHook()
	results, _ := f.runSingle(t, testContext(t), s, recorder.hook, f.input)
	requireChanged(t, s, results, f.jobNames, f.jobNames, f.publicKey)
	counts := map[int]int{}
	for party := range f.jobNames {
		if n := len(recorder.sent[relayRoute{from: f.hostile, to: party}]); n > 0 {
			counts[party] = n
		}
	}
	if len(counts) != len(f.jobNames)-1 {
		t.Fatalf("H sent to %d parties in a clean run, want every other party", len(counts))
	}
	return counts
}

func TestChangeACHostileWrongKey(t *testing.T) {
	forEachHostileFixture(t, "wrong-key", func(t *testing.T, s changeACScheme, f *hostileFixture) {
		otherBlobs, otherPublicKey := changeACDKG(t, s, f.oldLeaves, f.oldAccess)
		if bytes.Equal(otherPublicKey, f.publicKey) {
			t.Fatal("a second key generation produced the same public key")
		}
		results, _ := f.runSingle(t, failingRunContext(t), s, nil, func(party int) changeACInput {
			in := f.input(party)
			if party == f.hostile {
				in.oldBlob = otherBlobs[f.jobNames[party]]
			}
			return in
		})
		f.requireNotAgreed(t, s, results, f.hostile, partyFailed)
	})
}

func TestChangeACHostileTwoRuns(t *testing.T) {
	forEachHostileFixture(t, "two-runs", func(t *testing.T, s changeACScheme, f *hostileFixture) {
		// Each partition lists, by label, the parties that talk to H's
		// execution 1; every other party talks to execution 0. Both
		// executions receive everything sent to H.
		partitions := [][]string{{"n"}}
		if len(f.jobNames) == 5 {
			partitions = [][]string{{"c", "n2"}, {"n2"}, {"n1", "n2"}}
		}
		for _, second := range partitions {
			t.Run("execution 1 to "+strings.Join(second, ","), func(t *testing.T) {
				execution := make(map[int]int, len(f.jobNames))
				endpoints := make([]int, len(f.jobNames))
				for party, label := range f.labels {
					endpoints[party] = 1
					if slices.Contains(second, label) {
						execution[party] = 1
					}
				}
				endpoints[f.hostile] = 2
				// The hook routes every message of H: it delivers it to the
				// parties of the sending execution and drops it otherwise.
				relay := newHostileRelay(endpoints, func(route relayRoute, _ int, msg []byte) (int, []byte, bool) {
					if route.from != f.hostile {
						return route.to, msg, false
					}
					if route.endpoint != execution[route.to] {
						return route.to, nil, true
					}
					return route.to, msg, true
				})
				byEndpoint := f.run(t, failingRunContext(t), s, relay, f.input)
				// Each execution sends its first-round message to every
				// other quorum member before it receives anything.
				for hostileExecution := range 2 {
					requireHookHits(t, relay.hitsByEndpoint[[2]int{f.hostile, hostileExecution}], len(f.quorum)-1)
				}
				for hostileExecution := range 2 {
					results := make([]partyResult, len(byEndpoint))
					for party, partyResults := range byEndpoint {
						results[party] = partyResults[0]
					}
					results[f.hostile] = byEndpoint[f.hostile][hostileExecution]
					f.requireNotAgreed(t, s, results, f.hostile, partyFailed)
				}
			})
		}
	})
}

// tamperPositions is how many byte positions of each of H's messages are
// flipped: spread evenly over the message, first and last byte included.
const tamperPositions = 16

// tamperOffset returns the position-th of tamperPositions offsets in a
// message of length bytes. Lengths vary between runs, so it is computed from
// the message being sent.
func tamperOffset(position, length int) int {
	return position * (length - 1) / (tamperPositions - 1)
}

func TestChangeACHostileTamper(t *testing.T) {
	forEachHostileFixture(t, "tamper", func(t *testing.T, s changeACScheme, f *hostileFixture) {
		sent := f.hostileSendCounts(t, s)
		for to := range f.jobNames {
			for ord := range sent[to] {
				for position := range tamperPositions {
					t.Run(fmt.Sprintf("to %s message %d position %d", f.labels[to], ord, position), func(t *testing.T) {
						t.Parallel()
						results, hits := f.runSingle(t, failingRunContext(t), s, func(route relayRoute, gotOrd int, msg []byte) (int, []byte, bool) {
							if route.from == f.hostile && route.to == to && gotOrd == ord {
								msg[tamperOffset(position, len(msg))] ^= 0x01
								return route.to, msg, true
							}
							return route.to, msg, false
						}, f.input)
						requireHookHits(t, hits, 1)
						f.requireRefused(t, results, to)
						f.requireNotAgreed(t, s, results, f.hostile, partyFailed)
					})
				}
			}
		}

		first, second := len(f.jobNames)-2, len(f.jobNames)-1
		t.Run(fmt.Sprintf("final messages to %s and %s swapped", f.labels[first], f.labels[second]), func(t *testing.T) {
			t.Parallel()
			swapped := map[int]int{first: second, second: first}
			results, hits := f.runSingle(t, failingRunContext(t), s, func(route relayRoute, ord int, msg []byte) (int, []byte, bool) {
				if other, ok := swapped[route.to]; ok && route.from == f.hostile && ord == sent[route.to]-1 {
					return other, msg, true
				}
				return route.to, msg, false
			}, f.input)
			requireHookHits(t, hits, 2)
			f.requireRefused(t, results, first)
			f.requireRefused(t, results, second)
			f.requireNotAgreed(t, s, results, f.hostile, partyFailed)
		})
	})
}

func TestChangeACHostileWithholds(t *testing.T) {
	forEachHostileFixture(t, "withholds", func(t *testing.T, s changeACScheme, f *hostileFixture) {
		sent := f.hostileSendCounts(t, s)
		target := len(f.jobNames) - 1
		results, hits := f.runSingle(t, failingRunContext(t), s, func(route relayRoute, ord int, msg []byte) (int, []byte, bool) {
			if route.from == f.hostile && route.to == target && ord == sent[target]-1 {
				return route.to, nil, true
			}
			return route.to, msg, false
		}, f.input)
		requireHookHits(t, hits, 1)
		result := results[target]
		if !errors.Is(result.err, context.DeadlineExceeded) || result.blob != nil || result.sid != nil {
			t.Fatalf("party %s: want the context's error and no output, got %s", f.labels[target], f.describe(results))
		}
		f.requireNotAgreed(t, s, results, f.hostile, partyFailed)
	})
}

func TestChangeACStaleFinalMessages(t *testing.T) {
	forEachHostileFixture(t, "stale", func(t *testing.T, s changeACScheme, f *hostileFixture) {
		target := len(f.jobNames) - 1
		recorder := newRecordingHook()
		first, _ := f.runSingle(t, testContext(t), s, recorder.hook, f.input)
		requireChanged(t, s, first, f.jobNames, f.jobNames, f.publicKey)

		// The second run is honest except that the relay hands the target
		// every quorum member's final message of the first run.
		second, hits := f.runSingle(t, testContext(t), s, func(route relayRoute, ord int, msg []byte) (int, []byte, bool) {
			stale := recorder.sent[relayRoute{from: route.from, to: route.to}]
			if route.to == target && ord == len(stale)-1 {
				return route.to, append([]byte(nil), stale[ord]...), true
			}
			return route.to, msg, false
		}, f.input)
		requireHookHits(t, hits, len(f.quorum))

		// Pins the library's behavior: the target reproduces its result of
		// the first run and reports success, so only the sid comparison and
		// signing expose the split.
		got := second[target]
		if got.err != nil || got.blob == nil {
			t.Fatalf("target: want local success with a blob, got %s", f.describe(second))
		}
		if !bytes.Equal(got.blob, first[target].blob) || !bytes.Equal(got.sid, first[target].sid) {
			t.Fatal("target's result differs from its result of the first run")
		}
		for i, result := range second {
			if i == target {
				continue
			}
			if result.err != nil || result.blob == nil {
				t.Fatalf("party %s: want success in the second run, got %s", f.labels[i], f.describe(second))
			}
			if bytes.Equal(result.sid, got.sid) {
				t.Fatalf("party %s has the target's sid", f.labels[i])
			}
		}
		blobs := make(map[string][]byte, len(second))
		for i, result := range second {
			blobs[f.jobNames[i]] = result.blob
		}
		signers := append(append([]string(nil), f.quorum[1:]...), f.jobNames[target])
		signed := runSign(t, failingRunContext(t), s, f.newAccess, signers, blobs)
		for i, result := range signed {
			if !errors.Is(result.err, ErrProtocolFailure) || result.blob != nil {
				t.Fatalf("signer %s with the target's stale blob: want a protocol failure and no signature, got %v", signers[i], result.err)
			}
		}
		f.requireNotAgreed(t, s, second, -1, sidsDiffer)
	})
}

func TestChangeACDifferentInputs(t *testing.T) {
	forEachHostileFixture(t, "different-inputs", func(t *testing.T, s changeACScheme, f *hostileFixture) {
		k := f.newAccess.Nodes[f.newAccess.Root].ThresholdK
		renamedOld := append([]string(nil), f.oldLeaves...)
		renamedOld[len(renamedOld)-1] = scopedUUIDName("change-ac/hostile/different-inputs", "other")
		variants := []struct {
			name   string
			modify func(in *changeACInput)
		}{
			{name: "quorum missing a member", modify: func(in *changeACInput) { in.quorum = f.quorum[:len(f.quorum)-1] }},
			{name: "new structure with a higher threshold", modify: func(in *changeACInput) { in.newAccess = thresholdOf(k+1, f.jobNames...) }},
			{name: "old structure with a lost leaf renamed", modify: func(in *changeACInput) { in.oldAccess = thresholdOf(k, renamedOld...) }},
		}
		for _, variant := range variants {
			for _, deviating := range []int{f.hostile, len(f.jobNames) - 1} {
				t.Run(variant.name+" at "+f.labels[deviating], func(t *testing.T) {
					t.Parallel()
					results, _ := f.runSingle(t, failingRunContext(t), s, nil, func(party int) changeACInput {
						in := f.input(party)
						if party == deviating {
							variant.modify(&in)
						}
						return in
					})
					f.requireRefused(t, results, deviating)
					f.requireNotAgreed(t, s, results, -1, partyFailed)
				})
			}
		}
	})
}
