package main

import (
	"encoding/binary"
	"log/slog"
	"sync"
)

const (
	sftpOpen   = 3
	sftpClose  = 4
	sftpRead   = 5
	sftpWrite  = 6
	sftpStatus = 101
	sftpHandle = 102
	sftpData   = 103
)

type fileOperation struct {
	kind   byte
	path   string
	handle string
	size   uint32
	flags  uint32
}

type transfer struct {
	path    string
	flags   uint32
	read    uint64
	written uint64
	failed  bool
}

type sftpAudit struct {
	mu       sync.Mutex
	log      *slog.Logger
	pending  map[uint32]fileOperation
	open     map[string]*transfer
	streams  [2][]byte
	disabled bool
}

func newSFTPAudit(log *slog.Logger) *sftpAudit {
	return &sftpAudit{log: log, pending: make(map[uint32]fileOperation), open: make(map[string]*transfer)}
}

func (a *sftpAudit) observe(reply bool, data []byte) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.disabled {
		return
	}
	index := 0
	if reply {
		index = 1
	}
	stream := append(a.streams[index], data...)
	for len(stream) >= 4 {
		size := int(binary.BigEndian.Uint32(stream))
		if size < 1 || size > 2<<20 {
			a.disable()
			return
		}
		if len(stream) < 4+size {
			break
		}
		packet := stream[4 : 4+size]
		if len(packet) >= 5 && packet[0] > 2 {
			id := binary.BigEndian.Uint32(packet[1:])
			if reply {
				a.response(id, packet[0], packet[5:])
			} else {
				a.request(id, packet[0], packet[5:])
			}
		}
		if a.disabled {
			return
		}
		stream = stream[4+size:]
	}
	a.streams[index] = stream
}

func (a *sftpAudit) disable() {
	a.disabled = true
	a.streams = [2][]byte{}
	a.log.Error("file audit interrupted")
}

func takeString(data []byte) (string, []byte, bool) {
	if len(data) < 4 {
		return "", nil, false
	}
	size := uint64(binary.BigEndian.Uint32(data))
	if size > uint64(len(data)-4) {
		return "", nil, false
	}
	return string(data[4 : 4+size]), data[4+size:], true
}

func (a *sftpAudit) request(id uint32, kind byte, data []byte) {
	if kind != sftpOpen && kind != sftpClose && kind != sftpRead && kind != sftpWrite {
		return
	}
	name, rest, ok := takeString(data)
	if !ok {
		return
	}
	operation := fileOperation{kind: kind, handle: name}
	switch kind {
	case sftpOpen:
		if len(rest) < 4 {
			return
		}
		operation.path = name
		operation.flags = binary.BigEndian.Uint32(rest)
	case sftpWrite:
		if len(rest) < 12 {
			return
		}
		operation.size = binary.BigEndian.Uint32(rest[8:])
		if uint64(operation.size) > uint64(len(rest)-12) {
			return
		}
	}
	if _, exists := a.pending[id]; exists || len(a.pending) >= 8192 {
		a.disable()
		return
	}
	a.pending[id] = operation
}

func (a *sftpAudit) response(id uint32, kind byte, data []byte) {
	operation, ok := a.pending[id]
	if !ok {
		return
	}
	delete(a.pending, id)
	status := uint32(4)
	if kind == sftpStatus && len(data) >= 4 {
		status = binary.BigEndian.Uint32(data)
	}

	if operation.kind == sftpOpen {
		if kind == sftpHandle {
			if handle, _, ok := takeString(data); ok && len(a.open) < 1024 {
				a.open[handle] = &transfer{path: operation.path, flags: operation.flags}
				return
			}
			a.disable()
		}
		a.log.Info("file open failed", "path", operation.path, "flags", operation.flags, "status", status)
		return
	}
	tracked := a.open[operation.handle]
	if tracked == nil {
		return
	}
	switch operation.kind {
	case sftpRead:
		if kind == sftpData && len(data) >= 4 {
			tracked.read += uint64(binary.BigEndian.Uint32(data))
		} else if status != 1 {
			tracked.failed = true
		}
	case sftpWrite:
		if status == 0 {
			tracked.written += uint64(operation.size)
		} else {
			tracked.failed = true
		}
	case sftpClose:
		delete(a.open, operation.handle)
		outcome := "success"
		if status != 0 || tracked.failed {
			outcome = "failed"
		}
		a.record(tracked, outcome)
	}
}

func (a *sftpAudit) record(tracked *transfer, outcome string) {
	a.log.Info("file transfer", "path", tracked.path, "openFlags", tracked.flags,
		"downloadBytes", tracked.read, "uploadBytes", tracked.written, "outcome", outcome)
}

func (a *sftpAudit) finish() {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.disabled = true
	for _, tracked := range a.open {
		a.record(tracked, "interrupted")
	}
	clear(a.open)
}
