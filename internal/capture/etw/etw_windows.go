//go:build windows

package etw

import (
	"context"
	"errors"
	"fmt"
	"os/exec"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unsafe"

	"github.com/local/gbrl/internal/capture"
	"github.com/local/gbrl/internal/interceptor"
	"golang.org/x/sys/windows"
)

var (
	advapi32            = windows.NewLazySystemDLL("advapi32.dll")
	procStartTraceW     = advapi32.NewProc("StartTraceW")
	procControlTraceW   = advapi32.NewProc("ControlTraceW")
	procEnableTraceEx2  = advapi32.NewProc("EnableTraceEx2")
	procOpenTraceW      = advapi32.NewProc("OpenTraceW")
	procProcessTrace    = advapi32.NewProc("ProcessTrace")
	procCloseTrace      = advapi32.NewProc("CloseTrace")
)

const (
	wnodeFlagTracedGUID      = 0x00020000
	eventTraceRealTimeMode   = 0x00000100
	eventTraceControlQuery   = 0
	eventTraceControlStop    = 1
	eventControlCodeEnable   = 1
	traceLevelVerbose        = 5
	defaultEventBufSize      = 2048
	invalidTraceHandle       = ^uintptr(0)
)

// Compile-time interface checks.
var (
	_ capture.Backend = (*Tracer)(nil)
	_ capture.Session = (*Session)(nil)
)

// Tracer is a Windows ETW capture.Backend.
type Tracer struct {
	SessionPrefix string
}

// New returns a Windows ETW Tracer.
func New() *Tracer {
	return &Tracer{SessionPrefix: "gbrl-watch-"}
}

// Preflight verifies Administrator elevation for kernel ETW providers and
// reports Windows telemetry Capabilities (proc=full, fs=partial, net=partial).
func (t *Tracer) Preflight(ctx context.Context) (capture.Capabilities, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if !isElevated() {
		return nil, errors.New("etw: Administrator privileges required for kernel ETW providers")
	}
	return capture.Capabilities{
		"fs":   capture.SignalPartial,
		"net":  capture.SignalPartial,
		"proc": capture.SignalFull,
	}, nil
}

// Start launches spec.Command and attaches a real-time ETW trace session
// subscribed to Kernel-Process, Kernel-File, Kernel-Registry, and Kernel-Network.
func (t *Tracer) Start(ctx context.Context, spec capture.LaunchSpec) (capture.Session, error) {
	if spec.Command == "" {
		return nil, errors.New("etw: launch command must not be empty")
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if !isElevated() {
		return nil, errors.New("etw: Administrator privileges required to start ETW session")
	}

	sessionName := fmt.Sprintf("%s%d", t.SessionPrefix, time.Now().UnixNano())
	traceHandle, err := startETWSession(sessionName)
	if err != nil {
		return nil, err
	}

	for _, guidStr := range []string{
		ProviderKernelProcess,
		ProviderKernelFile,
		ProviderKernelRegistry,
		ProviderKernelNetwork,
	} {
		if enErr := enableETWProvider(traceHandle, guidStr); enErr != nil {
			_ = stopETWSession(sessionName)
			return nil, enErr
		}
	}

	cmd := exec.CommandContext(ctx, spec.Command, spec.Args...)
	cmd.Dir = spec.WorkDir
	if len(spec.Env) > 0 {
		cmd.Env = spec.Env
	}
	cmd.Stdin = spec.Stdin
	cmd.Stdout = spec.Stdout
	cmd.Stderr = spec.Stderr
	if err := cmd.Start(); err != nil {
		_ = stopETWSession(sessionName)
		return nil, fmt.Errorf("etw: start %q: %w", spec.Command, err)
	}

	rootPID := uint32(cmd.Process.Pid)
	s := &Session{
		sessionName: sessionName,
		traceHandle: traceHandle,
		tracker:     NewProcessTracker(rootPID, 0),
		events:      make(chan interceptor.CallRecord, defaultEventBufSize),
		done:        make(chan struct{}),
		cmd:         cmd,
	}

	go s.run(ctx)
	return s, nil
}

// Session represents an active Windows ETW capture session.
type Session struct {
	sessionName string
	traceHandle uintptr
	consumer    uintptr
	tracker     *ProcessTracker
	events      chan interceptor.CallRecord
	lost        atomic.Uint64
	done        chan struct{}
	stopOnce    sync.Once
	cmd         *exec.Cmd
}

// Events returns the channel of captured CallRecord events.
func (s *Session) Events() <-chan interceptor.CallRecord {
	return s.events
}

// Lost returns the total number of ETW events lost (kernel buffer drops + user drops).
func (s *Session) Lost() uint64 {
	return s.lost.Load()
}

// Stop terminates the target process, queries final ETW lost-event counters,
// and stops the ETW trace session.
func (s *Session) Stop(ctx context.Context) error {
	s.stopOnce.Do(func() {
		if s.cmd != nil && s.cmd.Process != nil {
			_ = s.cmd.Process.Kill()
		}
		if lost := queryETWLostEvents(s.sessionName); lost > 0 {
			s.lost.Add(lost)
		}
		_ = stopETWSession(s.sessionName)
		if s.consumer != 0 && s.consumer != invalidTraceHandle {
			_, _, _ = procCloseTrace.Call(s.consumer)
		}
	})

	select {
	case <-s.done:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (s *Session) run(ctx context.Context) {
	defer close(s.done)
	defer close(s.events)

	var activeSessMu sync.Mutex
	activeSessMu.Lock()
	currentSession = s
	activeSessMu.Unlock()

	if err := openAndProcessTrace(s.sessionName, &s.consumer); err != nil {
		// Wait for target process even if ProcessTrace exits early.
	}
	if s.cmd != nil {
		_ = s.cmd.Wait()
	}
	if lost := queryETWLostEvents(s.sessionName); lost > 0 {
		s.lost.Store(lost)
	}
	_ = stopETWSession(s.sessionName)
}

func (s *Session) emit(rec interceptor.CallRecord) {
	select {
	case s.events <- rec:
	default:
		s.lost.Add(1)
	}
}

var currentSession *Session

type eventTraceProperties struct {
	Wnode               wnodeHeader
	BufferSize          uint32
	MinimumBuffers      uint32
	MaximumBuffers      uint32
	MaximumFileSize     uint32
	LogFileMode         uint32
	FlushTimer          uint32
	EnableFlags         uint32
	AgeLimit            int32
	NumberOfBuffers     uint32
	FreeBuffers         uint32
	EventsLost          uint32
	BuffersWritten      uint32
	LogBuffersLost      uint32
	RealTimeBuffersLost uint32
	LoggerThreadId      windows.Handle
	LogFileNameOffset   uint32
	LoggerNameOffset    uint32
}

type wnodeHeader struct {
	BufferSize        uint32
	ProviderId        uint32
	HistoricalContext uint64
	TimeStamp         int64
	Guid              windows.GUID
	ClientContext     uint32
	Flags             uint32
}

type eventTraceLogfileW struct {
	LogFileName         *uint16
	LoggerName          *uint16
	CurrentTime         int64
	BuffersRead         uint32
	LogFileMode         uint32
	CurrentEvent        [88]byte
	LogfileHeader       [176]byte
	BufferCallback      uintptr
	BufferSize          uint32
	Filled              uint32
	EventsLost          uint32
	EventRecordCallback uintptr
	IsKernelTrace       uint32
	Context             uintptr
}

type eventRecord struct {
	EventHeader struct {
		Size            uint16
		HeaderType      uint16
		Flags           uint16
		EventProperty   uint16
		ThreadId        uint32
		ProcessId       uint32
		TimeStamp       int64
		ProviderId      windows.GUID
		EventDescriptor struct {
			Id      uint16
			Version uint8
			Channel uint8
			Level   uint8
			Opcode  uint8
			Task    uint16
			Keyword uint64
		}
		KernelTime uint32
		UserTime   uint32
		ActivityId windows.GUID
	}
	BufferContext struct {
		ProcessorNumber uint8
		Alignment       uint8
		LoggerId        uint16
	}
	ExtendedDataCount uint16
	UserDataLength    uint16
	ExtendedData      uintptr
	UserData          uintptr
	UserContext       uintptr
}

func isElevated() bool {
	var token windows.Token
	if err := windows.OpenProcessToken(windows.CurrentProcess(), windows.TOKEN_QUERY, &token); err != nil {
		return false
	}
	defer token.Close()
	return token.IsElevated()
}

func allocTraceProperties(sessionName string) ([]byte, *eventTraceProperties, error) {
	nameUTF16, err := windows.UTF16FromString(sessionName)
	if err != nil {
		return nil, nil, err
	}
	propSize := unsafe.Sizeof(eventTraceProperties{})
	totalSize := propSize + uintptr(len(nameUTF16)*2) + 2
	buf := make([]byte, totalSize)
	props := (*eventTraceProperties)(unsafe.Pointer(&buf[0]))
	props.Wnode.BufferSize = uint32(totalSize)
	props.Wnode.Flags = wnodeFlagTracedGUID
	props.Wnode.ClientContext = 1 // QPC clock
	props.BufferSize = 64
	props.MinimumBuffers = 8
	props.MaximumBuffers = 64
	props.LogFileMode = eventTraceRealTimeMode
	props.LoggerNameOffset = uint32(propSize)
	copy((*[1024]uint16)(unsafe.Pointer(&buf[propSize]))[:len(nameUTF16)], nameUTF16)
	return buf, props, nil
}

func startETWSession(sessionName string) (uintptr, error) {
	buf, props, err := allocTraceProperties(sessionName)
	if err != nil {
		return 0, err
	}
	namePtr, _ := windows.UTF16PtrFromString(sessionName)
	var handle uintptr
	r1, _, _ := procStartTraceW.Call(
		uintptr(unsafe.Pointer(&handle)),
		uintptr(unsafe.Pointer(namePtr)),
		uintptr(unsafe.Pointer(props)),
	)
	_ = buf
	if r1 != 0 {
		return 0, fmt.Errorf("etw: StartTraceW(%q) failed: error %d", sessionName, r1)
	}
	return handle, nil
}

func stopETWSession(sessionName string) error {
	buf, props, err := allocTraceProperties(sessionName)
	if err != nil {
		return err
	}
	namePtr, _ := windows.UTF16PtrFromString(sessionName)
	r1, _, _ := procControlTraceW.Call(
		0,
		uintptr(unsafe.Pointer(namePtr)),
		uintptr(unsafe.Pointer(props)),
		eventTraceControlStop,
	)
	_ = buf
	if r1 != 0 {
		return fmt.Errorf("etw: ControlTraceW stop failed: error %d", r1)
	}
	return nil
}

func queryETWLostEvents(sessionName string) uint64 {
	buf, props, err := allocTraceProperties(sessionName)
	if err != nil {
		return 0
	}
	namePtr, _ := windows.UTF16PtrFromString(sessionName)
	r1, _, _ := procControlTraceW.Call(
		0,
		uintptr(unsafe.Pointer(namePtr)),
		uintptr(unsafe.Pointer(props)),
		eventTraceControlQuery,
	)
	_ = buf
	if r1 != 0 {
		return 0
	}
	return uint64(props.EventsLost) + uint64(props.RealTimeBuffersLost)
}

func enableETWProvider(traceHandle uintptr, guidStr string) error {
	guid, err := windows.GUIDFromString(guidStr)
	if err != nil {
		return err
	}
	r1, _, _ := procEnableTraceEx2.Call(
		traceHandle,
		uintptr(unsafe.Pointer(&guid)),
		eventControlCodeEnable,
		traceLevelVerbose,
		0xFFFFFFFFFFFFFFFF,
		0,
		0,
		0,
	)
	if r1 != 0 {
		return fmt.Errorf("etw: EnableTraceEx2(%s) failed: error %d", guidStr, r1)
	}
	return nil
}

var etwCallback = syscall.NewCallback(func(recPtr uintptr) uintptr {
	s := currentSession
	if s == nil || recPtr == 0 {
		return 0
	}
	rec := (*eventRecord)(unsafe.Pointer(recPtr))
	ev := RawEvent{
		ProviderGUID: rec.EventHeader.ProviderId.String(),
		EventID:      rec.EventHeader.EventDescriptor.Id,
		PID:          rec.EventHeader.ProcessId,
		TID:          rec.EventHeader.ThreadId,
		Timestamp:    time.Now().UTC(),
	}
	if callRec, ok := DecodeRawEvent(ev, s.tracker); ok {
		s.emit(callRec)
	}
	return 0
})

func openAndProcessTrace(sessionName string, consumerOut *uintptr) error {
	namePtr, err := windows.UTF16PtrFromString(sessionName)
	if err != nil {
		return err
	}
	var logfile eventTraceLogfileW
	logfile.LoggerName = namePtr
	logfile.LogFileMode = eventTraceRealTimeMode | 0x10000000 // PROCESS_TRACE_MODE_EVENT_RECORD
	logfile.EventRecordCallback = etwCallback

	h, _, _ := procOpenTraceW.Call(uintptr(unsafe.Pointer(&logfile)))
	if h == invalidTraceHandle {
		return fmt.Errorf("etw: OpenTraceW(%q) failed", sessionName)
	}
	*consumerOut = h
	r1, _, _ := procProcessTrace.Call(
		uintptr(unsafe.Pointer(&h)),
		1,
		0,
		0,
	)
	if r1 != 0 {
		return fmt.Errorf("etw: ProcessTrace failed: error %d", r1)
	}
	return nil
}
