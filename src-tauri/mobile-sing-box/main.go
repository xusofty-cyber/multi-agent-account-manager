package main

import "C"

import (
	"context"
	"io"
	"math"
	"net"
	"net/http"
	"runtime/cgo"
	"time"
	"unsafe"

	"github.com/sagernet/sing-box"
	"github.com/sagernet/sing-box/include"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/json"
	M "github.com/sagernet/sing/common/metadata"
)

func writeError(buf *C.char, capacity C.size_t, msg string) {
	if buf == nil || capacity == 0 {
		return
	}
	size := int(math.MaxInt)
	if uint64(capacity) < uint64(math.MaxInt) {
		size = int(capacity)
	}
	if size <= 0 {
		return
	}
	s := unsafe.Slice((*byte)(unsafe.Pointer(buf)), size)
	if len(s) == 1 {
		s[0] = 0
		return
	}
	n := copy(s[:len(s)-1], msg)
	s[n] = 0
}

//export DiehaoSingBoxStart
func DiehaoSingBoxStart(config *C.char, errorBuffer *C.char, errorCapacity C.size_t) (handle C.size_t) {
	defer func() {
		if recover() != nil {
			writeError(errorBuffer, errorCapacity, "sing-box 初始化异常")
			handle = 0
		}
	}()
	if config == nil {
		writeError(errorBuffer, errorCapacity, "sing-box 配置为空")
		return 0
	}
	ctx := include.Context(context.Background())
	options, err := json.UnmarshalExtendedContext[option.Options](ctx, []byte(C.GoString(config)))
	if err != nil {
		writeError(errorBuffer, errorCapacity, err.Error())
		return 0
	}
	instance, err := box.New(box.Options{Context: ctx, Options: options})
	if err != nil {
		writeError(errorBuffer, errorCapacity, err.Error())
		return 0
	}
	defer func() {
		if handle == 0 {
			_ = instance.Close()
		}
	}()
	if err := instance.Start(); err != nil {
		writeError(errorBuffer, errorCapacity, err.Error())
		return 0
	}
	return C.size_t(cgo.NewHandle(instance))
}

//export DiehaoSingBoxStop
func DiehaoSingBoxStop(rawHandle C.size_t) {
	if rawHandle == 0 {
		return
	}
	defer func() { _ = recover() }()
	handle := cgo.Handle(rawHandle)
	instance, ok := handle.Value().(*box.Box)
	handle.Delete()
	if ok && instance != nil {
		_ = instance.Close()
	}
}

//export DiehaoSingBoxValidateOutbound
func DiehaoSingBoxValidateOutbound(config *C.char, errorBuffer *C.char, errorCapacity C.size_t) C.int {
	defer func() {
		if recover() != nil {
			writeError(errorBuffer, errorCapacity, "sing-box 校验异常")
		}
	}()
	if config == nil {
		writeError(errorBuffer, errorCapacity, "sing-box 配置为空")
		return 0
	}
	ctx := include.Context(context.Background())
	options, err := json.UnmarshalExtendedContext[option.Options](ctx, []byte(C.GoString(config)))
	if err != nil {
		writeError(errorBuffer, errorCapacity, err.Error())
		return 0
	}
	instance, err := box.New(box.Options{Context: ctx, Options: options})
	if err != nil {
		writeError(errorBuffer, errorCapacity, err.Error())
		return 0
	}
	_ = instance.Close()
	return 1
}

//export DiehaoSingBoxDelayTest
func DiehaoSingBoxDelayTest(
	rawHandle C.size_t,
	outboundTag *C.char,
	probeURL *C.char,
	timeoutMs C.int,
	errorBuffer *C.char,
	errorCapacity C.size_t,
) C.int {
	defer func() {
		if recover() != nil {
			writeError(errorBuffer, errorCapacity, "sing-box 测速异常")
		}
	}()
	if rawHandle == 0 || outboundTag == nil {
		writeError(errorBuffer, errorCapacity, "无效的测速参数")
		return -1
	}
	handle := cgo.Handle(rawHandle)
	instance, ok := handle.Value().(*box.Box)
	if !ok || instance == nil {
		writeError(errorBuffer, errorCapacity, "sing-box 实例不可用")
		return -1
	}
	tag := C.GoString(outboundTag)
	ob, found := instance.Outbound().Outbound(tag)
	if !found || ob == nil {
		writeError(errorBuffer, errorCapacity, "未找到出站节点")
		return -1
	}
	target := "http://www.gstatic.com/generate_204"
	if probeURL != nil {
		if s := C.GoString(probeURL); s != "" {
			target = s
		}
	}
	dur := 4500 * time.Millisecond
	if timeoutMs > 0 {
		dur = time.Duration(timeoutMs) * time.Millisecond
	}
	ctx, cancel := context.WithTimeout(context.Background(), dur)
	defer cancel()
	transport := &http.Transport{
		DisableKeepAlives: true,
		DialContext: func(dialCtx context.Context, network, addr string) (net.Conn, error) {
			return ob.DialContext(dialCtx, network, M.ParseSocksaddr(addr))
		},
	}
	defer transport.CloseIdleConnections()
	client := &http.Client{
		Transport: transport,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	if err != nil {
		writeError(errorBuffer, errorCapacity, err.Error())
		return -1
	}
	start := time.Now()
	resp, err := client.Do(req)
	if err != nil {
		writeError(errorBuffer, errorCapacity, err.Error())
		return -1
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	_ = resp.Body.Close()
	if resp.StatusCode >= 400 {
		writeError(errorBuffer, errorCapacity, "HTTP "+resp.Status)
		return -1
	}
	elapsed := int(time.Since(start).Milliseconds())
	if elapsed < 1 {
		elapsed = 1
	}
	return C.int(elapsed)
}

func main() {}
