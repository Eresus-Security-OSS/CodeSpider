package main

import (
	"net/http"
	"sync/atomic"
)

type daemonLifecycle struct {
	ready atomic.Bool
}

func (d *daemonLifecycle) setReady(ready bool) {
	d.ready.Store(ready)
}

func (d *daemonLifecycle) healthz(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte("ok"))
}

func (d *daemonLifecycle) readyz(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "application/json")
	if !d.ready.Load() {
		w.WriteHeader(http.StatusServiceUnavailable)
		_, _ = w.Write([]byte(`{"ready":false,"state":"starting_or_draining"}`))
		return
	}
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(`{"ready":true,"state":"ready"}`))
}
