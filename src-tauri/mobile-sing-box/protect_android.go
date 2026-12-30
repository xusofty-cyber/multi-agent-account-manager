//go:build android

package main

/*
#cgo android LDFLAGS: -landroid
#include <android/multinetwork.h>
*/
import "C"

import (
	"net"
	"os"
	"sync"
	"sync/atomic"
	"syscall"
)

var (
	bypassNetHandle  atomic.Uint64
	protectFailCount atomic.Uint64
	protectMu        sync.Mutex
	protectPath      string
	protectListener  *net.UnixListener
)

//export DiehaoSingBoxSetBypassNetwork
func DiehaoSingBoxSetBypassNetwork(netHandle C.uint64_t) {
	bypassNetHandle.Store(uint64(netHandle))
}

//export DiehaoSingBoxProtectFailCount
func DiehaoSingBoxProtectFailCount() C.uint64_t {
	return C.uint64_t(protectFailCount.Load())
}

//export DiehaoSingBoxProbeProtect
func DiehaoSingBoxProbeProtect(_ *C.char) C.int {
	handle := bypassNetHandle.Load()
	if handle == 0 {
		return -1
	}
	fd, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_DGRAM, 0)
	if err != nil {
		return -1
	}
	defer syscall.Close(fd)
	if rc := C.android_setsocknetwork(C.net_handle_t(handle), C.int(fd)); rc != 0 {
		return -1
	}
	return 0
}

func handleProtectConn(conn *net.UnixConn) {
	defer conn.Close()
	buf := make([]byte, 16)
	oob := make([]byte, syscall.CmsgSpace(4*8))
	_, oobn, _, _, err := conn.ReadMsgUnix(buf, oob)
	if err != nil {
		return
	}
	msgs, err := syscall.ParseSocketControlMessage(oob[:oobn])
	if err != nil {
		return
	}
	handle := bypassNetHandle.Load()
	var protectErr byte = 0
	for _, msg := range msgs {
		fds, err := syscall.ParseUnixRights(&msg)
		if err != nil {
			protectErr = 1
			continue
		}
		for _, fd := range fds {
			if handle != 0 {
				if rc := C.android_setsocknetwork(C.net_handle_t(handle), C.int(fd)); rc != 0 {
					protectErr = 1
					protectFailCount.Add(1)
				}
			}
			_ = syscall.Close(fd)
		}
	}
	_, _ = conn.Write([]byte{protectErr})
}

//export DiehaoSingBoxEnsureProtectServer
func DiehaoSingBoxEnsureProtectServer(socketPath *C.char, errorBuffer *C.char, errorCapacity C.size_t) C.int {
	defer func() {
		if recover() != nil {
			writeError(errorBuffer, errorCapacity, "protect socket 初始化异常")
		}
	}()
	if socketPath == nil {
		writeError(errorBuffer, errorCapacity, "protect socket 路径为空")
		return 0
	}
	path := C.GoString(socketPath)
	if path == "" {
		writeError(errorBuffer, errorCapacity, "protect socket 路径为空")
		return 0
	}

	protectMu.Lock()
	defer protectMu.Unlock()

	if protectListener != nil && protectPath == path {
		return 1
	}
	if protectListener != nil {
		_ = protectListener.Close()
		protectListener = nil
		if protectPath != "" {
			_ = os.Remove(protectPath)
		}
	}
	_ = os.Remove(path)
	ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		writeError(errorBuffer, errorCapacity, err.Error())
		return 0
	}
	_ = os.Chmod(path, 0600)
	protectListener = ln
	protectPath = path

	go func(listener *net.UnixListener) {
		for {
			conn, err := listener.AcceptUnix()
			if err != nil {
				return
			}
			go handleProtectConn(conn)
		}
	}(ln)
	return 1
}
