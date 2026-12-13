//go:build windows

package windows

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"

	"github.com/MunninWard/MunninWard-agent/internal/logging"
	"github.com/MunninWard/MunninWard-agent/internal/logs"
)

// Windows Event Log API (wevtapi.dll), pull subscription with a bookmark: the bookmark of the
// last stored event is kept, so a restart continues after it.
var (
	wevtapi                      = windows.NewLazySystemDLL("wevtapi.dll")
	procEvtSubscribe             = wevtapi.NewProc("EvtSubscribe")
	procEvtNext                  = wevtapi.NewProc("EvtNext")
	procEvtRender                = wevtapi.NewProc("EvtRender")
	procEvtClose                 = wevtapi.NewProc("EvtClose")
	procEvtCreateBookmark        = wevtapi.NewProc("EvtCreateBookmark")
	procEvtUpdateBookmark        = wevtapi.NewProc("EvtUpdateBookmark")
	procEvtOpenPublisherMetadata = wevtapi.NewProc("EvtOpenPublisherMetadata")
	procEvtFormatMessage         = wevtapi.NewProc("EvtFormatMessage")
)

const (
	evtSubscribeToFutureEvents     = 1
	evtSubscribeStartAfterBookmark = 3
	evtSubscribeStrict             = 0x10000
	evtRenderEventXML              = 1
	evtRenderBookmark              = 2
	evtFormatMessageEvent          = 1
	batchSize                      = 64
	errorNoMoreItems               = syscall.Errno(259)
	errorInsufficientBuffer        = syscall.Errno(122)
	errorEvtMessageNotFound        = syscall.Errno(15027)
)

type evtHandle uintptr

func evtClose(handle evtHandle) {
	if handle != 0 {
		_, _, _ = procEvtClose.Call(uintptr(handle))
	}
}

// render returns an event or bookmark as XML (two calls: size, then content).
func render(handle evtHandle, flags uint32) (string, error) {
	var used, count uint32
	r, _, err := procEvtRender.Call(0, uintptr(handle), uintptr(flags), 0, 0,
		uintptr(unsafe.Pointer(&used)), uintptr(unsafe.Pointer(&count)))
	if r == 0 && !errors.Is(err, errorInsufficientBuffer) {
		return "", fmt.Errorf("EvtRender: %w", err)
	}
	buffer := make([]uint16, used/2+1)
	r, _, err = procEvtRender.Call(0, uintptr(handle), uintptr(flags), uintptr(len(buffer)*2),
		uintptr(unsafe.Pointer(&buffer[0])), uintptr(unsafe.Pointer(&used)), uintptr(unsafe.Pointer(&count)))
	if r == 0 {
		return "", fmt.Errorf("EvtRender: %w", err)
	}
	return windows.UTF16ToString(buffer), nil
}

type eventLogSource struct {
	channel     string
	minSeverity string
	state       *logs.StateStore
	publishers  map[string]evtHandle
}

func (s *eventLogSource) Name() string { return "eventlog:" + s.channel }
func (s *eventLogSource) key() string  { return "eventlog:" + strings.ToLower(s.channel) }

// subscribe opens the channel after the saved bookmark, or from now when there is none (or the
// bookmark no longer exists, e.g. the log was cleared).
func (s *eventLogSource) subscribe(signal windows.Handle, bookmark evtHandle, resume bool) (evtHandle, error) {
	channel, err := windows.UTF16PtrFromString(s.channel)
	if err != nil {
		return 0, err
	}
	query, err := windows.UTF16PtrFromString(eventQuery(s.channel, s.minSeverity))
	if err != nil {
		return 0, err
	}
	flags := uintptr(evtSubscribeToFutureEvents)
	bookmarkArg := uintptr(0)
	if resume {
		flags, bookmarkArg = evtSubscribeStartAfterBookmark|evtSubscribeStrict, uintptr(bookmark)
	}
	r, _, callErr := procEvtSubscribe.Call(0, uintptr(signal), uintptr(unsafe.Pointer(channel)),
		uintptr(unsafe.Pointer(query)), bookmarkArg, 0, 0, flags)
	if r == 0 {
		return 0, fmt.Errorf("subscribe to %s: %w", s.channel, callErr)
	}
	return evtHandle(r), nil
}

func (s *eventLogSource) Run(ctx context.Context, emit func(logs.Event)) error {
	s.publishers = map[string]evtHandle{}
	defer func() {
		for _, handle := range s.publishers {
			evtClose(handle)
		}
	}()

	var saved string
	s.state.Get(s.key(), &saved)
	var bookmark evtHandle
	resume := false
	if saved != "" {
		text, _ := windows.UTF16PtrFromString(saved)
		if r, _, _ := procEvtCreateBookmark.Call(uintptr(unsafe.Pointer(text))); r != 0 {
			bookmark, resume = evtHandle(r), true
		}
	}
	if bookmark == 0 {
		r, _, err := procEvtCreateBookmark.Call(0)
		if r == 0 {
			return fmt.Errorf("EvtCreateBookmark: %w", err)
		}
		bookmark = evtHandle(r)
	}
	defer evtClose(bookmark)

	signal, err := windows.CreateEvent(nil, 1, 1, nil)
	if err != nil {
		return fmt.Errorf("CreateEvent: %w", err)
	}
	defer windows.CloseHandle(signal)

	subscription, err := s.subscribe(signal, bookmark, resume)
	if err != nil && resume {
		subscription, err = s.subscribe(signal, bookmark, false)
	}
	if err != nil {
		return fmt.Errorf("subscribe to %s: %w", s.channel, err)
	}
	defer evtClose(subscription)

	for {
		if ctx.Err() != nil {
			return nil
		}
		event, waitErr := windows.WaitForSingleObject(signal, 1000)
		if waitErr != nil {
			return fmt.Errorf("wait for events: %w", waitErr)
		}
		if event != windows.WAIT_OBJECT_0 {
			continue
		}
		stored, err := s.drain(subscription, bookmark, emit)
		if err != nil {
			return fmt.Errorf("read events from %s: %w", s.channel, err)
		}
		if stored {
			text, err := render(bookmark, evtRenderBookmark)
			if err != nil {
				// Events may be read again after a restart; keep collecting.
				logging.LogError(fmt.Errorf("render event log bookmark: %w", err), "channel", s.channel)
			} else {
				s.state.Set(s.key(), text)
				if err := s.state.Save(); err != nil {
					logging.LogError(fmt.Errorf("save event log position: %w", err), "channel", s.channel)
				}
			}
		}
		if err := windows.ResetEvent(signal); err != nil {
			return fmt.Errorf("ResetEvent: %w", err)
		}
	}
}

// drain reads every waiting event. The bookmark moves only past events stored in the buffer.
func (s *eventLogSource) drain(subscription, bookmark evtHandle, emit func(logs.Event)) (bool, error) {
	stored := false
	events := make([]evtHandle, batchSize)
	for {
		var returned uint32
		r, _, err := procEvtNext.Call(uintptr(subscription), batchSize, uintptr(unsafe.Pointer(&events[0])), 0, 0,
			uintptr(unsafe.Pointer(&returned)))
		if r == 0 {
			if errors.Is(err, errorNoMoreItems) {
				return stored, nil
			}
			return stored, fmt.Errorf("EvtNext: %w", err)
		}
		for i := 0; i < int(returned); i++ {
			handle := events[i]
			ok := s.emitEvent(handle, bookmark, emit)
			evtClose(handle)
			if !ok {
				for _, rest := range events[i+1 : returned] {
					evtClose(rest)
				}
				return stored, errors.New("event could not be stored")
			}
			stored = true
		}
	}
}

func (s *eventLogSource) emitEvent(handle, bookmark evtHandle, emit func(logs.Event)) bool {
	text, err := render(handle, evtRenderEventXML)
	if err != nil {
		return true // unreadable record: skip it
	}
	record, err := parseEventXML(text)
	if err != nil {
		return true
	}
	message := s.message(record.Provider, handle)
	if message == "" {
		message = record.fallbackMessage()
	}
	fields := map[string]any{
		"channel":  record.Channel,
		"provider": record.Provider,
		"eventId":  record.EventID,
		"level":    record.Level,
	}
	if len(record.Winlog) > 0 {
		fields["winlog"] = map[string]any{"data": record.Winlog}
	}
	committed := false
	emit(logs.Event{
		Time:     record.Time,
		Severity: record.severity(),
		Category: "system",
		Message:  message,
		Origin:   "eventlog:" + record.Channel,
		Fields:   fields,
		Routine:  record.routineLogon(),
		Commit: func() {
			committed = true
			_, _, _ = procEvtUpdateBookmark.Call(uintptr(bookmark), uintptr(handle))
		},
	})
	return committed
}

// message formats the event's text with its provider's message table ("" when unavailable).
func (s *eventLogSource) message(provider string, event evtHandle) string {
	publisher, ok := s.publishers[provider]
	if !ok {
		name, err := windows.UTF16PtrFromString(provider)
		if err == nil {
			r, _, _ := procEvtOpenPublisherMetadata.Call(0, uintptr(unsafe.Pointer(name)), 0, 0, 0)
			publisher = evtHandle(r)
		}
		s.publishers[provider] = publisher // 0 = no metadata; not retried
	}
	if publisher == 0 {
		return ""
	}
	var used uint32
	r, _, err := procEvtFormatMessage.Call(uintptr(publisher), uintptr(event), 0, 0, 0, evtFormatMessageEvent, 0, 0,
		uintptr(unsafe.Pointer(&used)))
	if r == 0 && !errors.Is(err, errorInsufficientBuffer) {
		return ""
	}
	buffer := make([]uint16, used+1)
	r, _, err = procEvtFormatMessage.Call(uintptr(publisher), uintptr(event), 0, 0, 0, evtFormatMessageEvent,
		uintptr(len(buffer)), uintptr(unsafe.Pointer(&buffer[0])), uintptr(unsafe.Pointer(&used)))
	if r == 0 && !errors.Is(err, errorEvtMessageNotFound) {
		return ""
	}
	return strings.TrimSpace(windows.UTF16ToString(buffer))
}
