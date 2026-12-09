package main

import (
	"errors"
	"time"
	"unsafe"

	"banwarden/core"

	"golang.org/x/sys/windows"
)

// Thin wrapper around the Windows Event Log API (wevtapi.dll).
// https://learn.microsoft.com/windows/win32/api/winevt/

var (
	wevtapi       = windows.NewLazySystemDLL("wevtapi.dll")
	procEvtQuery  = wevtapi.NewProc("EvtQuery")
	procEvtNext   = wevtapi.NewProc("EvtNext")
	procEvtRender = wevtapi.NewProc("EvtRender")
	procEvtClose  = wevtapi.NewProc("EvtClose")
)

const (
	evtQueryChannelPath      = 0x1   // EVT_QUERY_FLAGS
	evtQueryReverseDirection = 0x200 // newest record first
	evtRenderEventXML        = 1     // EVT_RENDER_FLAGS
	infinite                 = 0xFFFFFFFF

	evtBatch = 64

	// Records are in the order they were written, which is almost but not
	// strictly the order of their TimeCreated. Reading continues this far
	// past the first record that is older than the wanted window.
	evtOrderSlack = time.Minute
)

// lastError turns the error returned by LazyProc.Call into a usable error.
// Call always returns a non-nil error (an Errno taken from GetLastError);
// Errno(0) means the function failed without setting an error code.
func lastError(err error, fn string) error {
	var errno windows.Errno
	if errors.As(err, &errno) && errno == 0 {
		return errors.New(fn + " failed without an error code")
	}
	return err
}

// readEvents returns the events of one log that are younger than maxAge,
// newest first, at most limit records.
//
// The log is read newest first without an XPath filter and reading stops at
// the first record that is clearly older than maxAge (like the original
// EvlWatcher). A timediff() XPath filter would make the event log service
// scan the whole log on every call to find further matches, which is slow on
// a large Security log.
func readEvents(channel string, maxAge time.Duration, limit int) ([]core.Event, error) {
	chPtr, err := windows.UTF16PtrFromString(channel)
	if err != nil {
		return nil, err
	}
	qPtr, err := windows.UTF16PtrFromString("*")
	if err != nil {
		return nil, err
	}
	cutoff := time.Now().Add(-maxAge)
	stopAt := cutoff.Add(-evtOrderSlack)

	h, _, callErr := procEvtQuery.Call(0,
		uintptr(unsafe.Pointer(chPtr)),
		uintptr(unsafe.Pointer(qPtr)),
		evtQueryChannelPath|evtQueryReverseDirection)
	if h == 0 {
		return nil, lastError(callErr, "EvtQuery")
	}
	defer procEvtClose.Call(h)

	var out []core.Event
	handles := make([]uintptr, evtBatch)
	buf := make([]uint16, 16*1024)
	done := false
	for !done && len(out) < limit {
		var returned uint32
		r, _, callErr := procEvtNext.Call(h,
			uintptr(len(handles)),
			uintptr(unsafe.Pointer(&handles[0])),
			infinite, 0,
			uintptr(unsafe.Pointer(&returned)))
		if r == 0 {
			if errors.Is(callErr, windows.ERROR_NO_MORE_ITEMS) {
				break
			}
			return out, lastError(callErr, "EvtNext")
		}
		// every returned handle must be closed, also after deciding to stop
		for i := 0; i < int(returned) && i < len(handles); i++ {
			if !done && len(out) < limit {
				if xml, err := renderXML(handles[i], &buf); err == nil {
					if t, ok := core.EventTime(xml); ok {
						switch {
						case !t.Before(cutoff):
							out = append(out, core.Event{Time: t, XML: xml})
						case t.Before(stopAt):
							done = true
						}
					}
				}
			}
			procEvtClose.Call(handles[i])
		}
	}
	return out, nil
}

// renderXML renders one event as XML. EvtRender takes and returns buffer
// sizes in bytes; the buffer holds UTF-16 characters.
func renderXML(event uintptr, buf *[]uint16) (string, error) {
	for attempt := 0; attempt < 2; attempt++ {
		var used, props uint32
		r, _, callErr := procEvtRender.Call(0, event, evtRenderEventXML,
			uintptr(len(*buf)*2),
			uintptr(unsafe.Pointer(&(*buf)[0])),
			uintptr(unsafe.Pointer(&used)),
			uintptr(unsafe.Pointer(&props)))
		if r != 0 {
			n := int(used / 2)
			if n > len(*buf) {
				n = len(*buf)
			}
			return windows.UTF16ToString((*buf)[:n]), nil
		}
		if !errors.Is(callErr, windows.ERROR_INSUFFICIENT_BUFFER) {
			return "", lastError(callErr, "EvtRender")
		}
		*buf = make([]uint16, used/2+1024)
	}
	return "", windows.ERROR_INSUFFICIENT_BUFFER
}

// explainLogError turns the usual event log failures into plain words.
func explainLogError(err error) string {
	switch {
	case errors.Is(err, windows.ERROR_EVT_CHANNEL_NOT_FOUND):
		return "this log does not exist on this computer (the product is not installed), rule is idle"
	case errors.Is(err, windows.ERROR_ACCESS_DENIED):
		return "access denied, run as Administrator"
	}
	return err.Error()
}
