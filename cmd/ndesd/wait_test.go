package main

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"
)

type waitReply struct {
	code    int
	arrived string
	ids     []string
	err     error
}

// longPoll runs GET /v1/inbox/wait with token and sends the reply on the returned channel.
func (e *testServerEnv) longPoll(token string) <-chan waitReply {
	out := make(chan waitReply, 1)
	go func() {
		req, _ := http.NewRequest(http.MethodGet, e.baseURL+"/v1/inbox/wait", nil)
		req.Header.Set("Authorization", "Bearer "+token)
		resp, err := e.client.Do(req)
		if err != nil {
			out <- waitReply{err: err}
			return
		}
		defer resp.Body.Close()
		body, _ := io.ReadAll(resp.Body)
		r := waitReply{code: resp.StatusCode, arrived: resp.Header.Get("X-Ndes-Arrived")}
		if resp.StatusCode == http.StatusOK {
			var v struct {
				IDs []string `json:"ids"`
			}
			if err := json.Unmarshal(body, &v); err != nil {
				r.err = err
			}
			r.ids = v.IDs
			if ct := resp.Header.Get("Content-Type"); ct != "application/json" {
				r.err = &json.UnsupportedValueError{Str: "content type " + ct}
			}
		}
		out <- r
	}()
	return out
}

// waitForWaiters blocks until n long polls are parked in the server.
func (e *testServerEnv) waitForWaiters(n int) {
	e.t.Helper()
	end := time.Now().Add(5 * time.Second)
	for len(e.srv.waitSem) != n {
		if time.Now().After(end) {
			e.t.Fatalf("%d waiters, want %d", len(e.srv.waitSem), n)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func recvReply(t *testing.T, ch <-chan waitReply, within time.Duration) waitReply {
	t.Helper()
	select {
	case r := <-ch:
		if r.err != nil {
			t.Fatalf("long poll: %v", r.err)
		}
		return r
	case <-time.After(within):
		t.Fatalf("no answer within %v", within)
		return waitReply{}
	}
}

func TestInboxWaitWakesOnClientSealedUpload(t *testing.T) {
	env := sealedEnv(t, func(o *serverOpts) { o.waitTimeout = 30 * time.Second })
	ch := env.longPoll(pullToken)
	env.waitForWaiters(1)
	id, data := env.sealedFile(100)
	if code, body := env.call("PUT", "/inbox/"+id.String(), uploadToken, data, nil); code != 201 {
		t.Fatalf("upload: %d %s", code, body)
	}
	r := recvReply(t, ch, 5*time.Second)
	if r.code != 200 || r.arrived != "1" || !slices.Contains(r.ids, id.String()) {
		t.Fatalf("woke with %+v", r)
	}
	// A repeated identical upload stores nothing new and wakes no one.
	ch = env.longPoll(pullToken)
	env.waitForWaiters(1)
	if code, _ := env.call("PUT", "/inbox/"+id.String(), uploadToken, data, nil); code != 200 {
		t.Fatalf("idempotent retry: %d", code)
	}
	select {
	case r := <-ch:
		t.Fatalf("a retry of a stored file woke the waiter: %+v", r)
	case <-time.After(200 * time.Millisecond):
	}
	env.cancel() // let the remaining waiter go
	<-ch
}

func TestInboxWaitTimesOutWithTheList(t *testing.T) {
	env := sealedEnv(t, func(o *serverOpts) { o.waitTimeout = 150 * time.Millisecond })
	id, data := env.sealedFile(10)
	if code, _ := env.call("PUT", "/inbox/"+id.String(), uploadToken, data, nil); code != 201 {
		t.Fatal("upload")
	}
	start := time.Now()
	r := recvReply(t, env.longPoll(pullToken), 5*time.Second)
	if r.code != 200 || r.arrived != "0" || !slices.Equal(r.ids, []string{id.String()}) {
		t.Fatalf("timeout reply %+v", r)
	}
	if d := time.Since(start); d < 100*time.Millisecond {
		t.Fatalf("answered after %v: an upload before the request must not count", d)
	}
	if len(env.srv.waitSem) != 0 || len(env.srv.reqSem) != 0 {
		t.Fatal("slots not given back")
	}
	// Empty inbox: "ids":[] rather than null.
	if code, _ := env.call("DELETE", "/inbox/"+id.String(), pullToken, nil, nil); code != 204 {
		t.Fatal("delete")
	}
	if r := recvReply(t, env.longPoll(pullToken), 5*time.Second); r.code != 200 || r.ids == nil || len(r.ids) != 0 {
		t.Fatalf("empty inbox reply %+v", r)
	}
}

func TestInboxWaitAuthRoleAndQuery(t *testing.T) {
	env := sealedEnv(t, func(o *serverOpts) { o.waitTimeout = 100 * time.Millisecond })
	if code, _ := env.call("GET", "/v1/inbox/wait", uploadToken, nil, nil); code != 403 {
		t.Fatalf("upload-only token: %d", code)
	}
	if code, _ := env.call("GET", "/v1/inbox/wait", "", nil, nil); code != 401 {
		t.Fatalf("no token: %d", code)
	}
	if code, _ := env.call("GET", "/v1/inbox/wait?x=1", pullToken, nil, nil); code != 400 {
		t.Fatalf("query string: %d", code)
	}
	if code, _ := env.call("GET", "/v1/inbox/wait?", pullToken, nil, nil); code != 400 {
		t.Fatalf("empty query: %d", code)
	}
	if code, _ := env.call("POST", "/v1/inbox/wait", pullToken, nil, nil); code != 405 {
		t.Fatalf("POST: %d", code)
	}
	for _, tok := range []string{pullToken, testBearerToken} {
		if code, _ := env.call("GET", "/v1/inbox/wait", tok, nil, nil); code != 200 {
			t.Fatalf("pulling token: %d", code)
		}
	}
	if len(env.srv.waitSem) != 0 {
		t.Fatal("refused requests left a waiter slot taken")
	}
}

func TestInboxWaitersDoNotHoldRequestSlotsAndAreCapped(t *testing.T) {
	env := sealedEnv(t, func(o *serverOpts) {
		o.waitTimeout = 30 * time.Second
		o.maxConcurrentReqs = 2
		o.maxWaiters = 3
	})
	var chans []<-chan waitReply
	// One at a time: three arriving together would compete for the two request slots before they park.
	for i, tok := range []string{pullToken, pullToken, testBearerToken} { // at most maxWaitsPerToken per token
		chans = append(chans, env.longPoll(tok))
		env.waitForWaiters(i + 1)
	}
	if n := len(env.srv.reqSem); n != 0 {
		t.Fatalf("waiters hold %d request slots", n)
	}
	// Ordinary requests still get through, more than maxConcurrentReqs of them in a row.
	for range 3 {
		if code, _ := env.call("GET", "/inbox", pullToken, nil, nil); code != 200 {
			t.Fatalf("GET /inbox while waiters wait: %d", code)
		}
	}
	if code, body := env.call("GET", "/v1/inbox/wait", testBearerToken, nil, nil); code != 429 {
		t.Fatalf("a waiter over the cap: %d %s", code, body)
	}
	// An upload still works and wakes all of them.
	id, data := env.sealedFile(10)
	if code, _ := env.call("PUT", "/inbox/"+id.String(), uploadToken, data, nil); code != 201 {
		t.Fatal("upload")
	}
	for _, ch := range chans {
		if r := recvReply(t, ch, 5*time.Second); r.arrived != "1" {
			t.Fatalf("not woken: %+v", r)
		}
	}
	env.waitForWaiters(0)
}

// C08: one token cannot take every waiter slot. AGY-13: a token revoked while it waits gets no list.
func TestInboxWaitPerTokenCapAndRecheckOnWake(t *testing.T) {
	env := sealedEnv(t, func(o *serverOpts) { o.waitTimeout = 30 * time.Second; o.maxWaiters = 8 })
	a, b := env.longPoll(pullToken), env.longPoll(pullToken)
	env.waitForWaiters(2)
	if code, body := env.call("GET", "/v1/inbox/wait", pullToken, nil, nil); code != 429 || !strings.Contains(body, "this token") {
		t.Fatalf("a third waiter for one token: %d %s", code, body)
	}
	owner := env.longPoll(testBearerToken) // another token still gets a slot
	env.waitForWaiters(3)

	// The pull token is revoked while its two waiters wait; then a file arrives.
	env.srv.setTokens(mustTokens(t, "upload phone "+hashHex(uploadToken), "both owner "+hashHex(testBearerToken)))
	id, data := env.sealedFile(10)
	if code, _ := env.call("PUT", "/inbox/"+id.String(), uploadToken, data, nil); code != 201 {
		t.Fatal("upload")
	}
	for _, ch := range []<-chan waitReply{a, b} {
		select {
		case r := <-ch:
			if r.code != http.StatusUnauthorized || r.ids != nil || r.arrived != "" {
				t.Fatalf("a revoked waiter got %+v", r)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("no answer")
		}
	}
	if r := recvReply(t, owner, 5*time.Second); r.code != 200 || !slices.Contains(r.ids, id.String()) {
		t.Fatalf("the owner's waiter: %+v", r)
	}
	env.waitForWaiters(0)
	if len(env.srv.waits) != 0 {
		t.Fatalf("per-token waiter counts leaked: %v", env.srv.waits)
	}
}

func TestInboxWaitReleasedWhenTheInboxCloses(t *testing.T) {
	env := sealedEnv(t, func(o *serverOpts) { o.waitTimeout = time.Minute })
	ch := env.longPoll(pullToken)
	env.waitForWaiters(1)
	env.cancel()
	if r := recvReply(t, ch, 5*time.Second); r.code != http.StatusServiceUnavailable {
		t.Fatalf("closed inbox: %+v", r)
	}
	// Shutdown does not hang on a waiter either (the base context is cancelled first, as main does).
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := env.httpSrv.Shutdown(ctx); err != nil {
		t.Fatalf("shutdown: %v", err)
	}
}

func TestInboxWaitClientGoneFreesTheSlot(t *testing.T) {
	env := sealedEnv(t, func(o *serverOpts) { o.waitTimeout = time.Minute })
	ctx, cancel := context.WithCancel(context.Background())
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, env.baseURL+"/v1/inbox/wait", nil)
	req.Header.Set("Authorization", "Bearer "+pullToken)
	done := make(chan struct{})
	go func() { _, _ = env.client.Do(req); close(done) }()
	env.waitForWaiters(1)
	cancel()
	<-done
	env.waitForWaiters(0)
}

// Managed mode, own sync listener: a long poll on the running inbox is let go when the owner stops it,
// and stopping does not wait for the 50 s hold.
func TestManagedInboxWaitReleasedOnStop(t *testing.T) {
	e := newAdminEnv(t)
	e.m.setPassword("correct horse battery")
	e.ok("POST", "/api/login", map[string]string{"password": "correct horse battery"})
	var tok struct{ Token string }
	tok.Token = e.pairMac("mac")
	var st syncStatus
	e.ok("POST", "/api/settings", map[string]any{"listen": freeAddr(t), "max_upload_bytes": 10 << 20, "max_inbox_files": 5, "max_concurrent_uploads": 2})
	json.Unmarshal(e.ok("POST", "/api/server/start", nil).Body.Bytes(), &st)
	if !st.Running {
		t.Fatalf("not running: %+v", st)
	}
	done := make(chan int, 1)
	go func() {
		req, _ := http.NewRequest("GET", "http://"+st.Addr+"/v1/inbox/wait", nil)
		req.Header.Set("Authorization", "Bearer "+tok.Token)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			done <- -1
			return
		}
		resp.Body.Close()
		done <- resp.StatusCode
	}()
	h := e.m.handler.Load()
	end := time.Now().Add(5 * time.Second)
	for len(h.waitSem) != 1 {
		if time.Now().After(end) {
			t.Fatal("the long poll never reached the inbox")
		}
		time.Sleep(5 * time.Millisecond)
	}
	start := time.Now()
	if err := e.m.stop(); err != nil {
		t.Fatal(err)
	}
	if d := time.Since(start); d > 5*time.Second {
		t.Fatalf("stop took %v", d)
	}
	select {
	case code := <-done:
		if code != http.StatusServiceUnavailable && code != -1 {
			t.Fatalf("waiter got %d", code)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("waiter still held after stop")
	}
}
