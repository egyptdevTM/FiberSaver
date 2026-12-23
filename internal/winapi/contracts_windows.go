//go:build windows && (amd64 || arm64)

package winapi

import "unsafe"

// GUID mirrors Windows GUID in guiddef.h (16 bytes).
type GUID struct {
	Data1 uint32
	Data2 uint16
	Data3 uint16
	Data4 [8]byte
}

// KernelNetworkProviderGUID identifies Microsoft-Windows-Kernel-Network:
// {7dd42a49-5329-4832-8dfd-43d979153a88}.
var KernelNetworkProviderGUID = GUID{
	Data1: 0x7dd42a49,
	Data2: 0x5329,
	Data3: 0x4832,
	Data4: [8]byte{0x8d, 0xfd, 0x43, 0xd9, 0x79, 0x15, 0x3a, 0x88},
}

// EventDescriptor mirrors EVENT_DESCRIPTOR in evntprov.h (16 bytes).
type EventDescriptor struct {
	ID      uint16
	Version uint8
	Channel uint8
	Level   uint8
	Opcode  uint8
	Task    uint16
	Keyword uint64
}

// EtwBufferContext mirrors ETW_BUFFER_CONTEXT in relogger.h (4 bytes).
type EtwBufferContext struct {
	ProcessorIndex uint16
	LoggerID       uint16
}

// EventHeader mirrors EVENT_HEADER in evntcons.h (80 bytes on amd64).
type EventHeader struct {
	Size            uint16
	HeaderType      uint16
	Flags           uint16
	EventProperty   uint16
	ThreadID        uint32
	ProcessID       uint32 // Do not use for Kernel-Network attribution; read UserData payload.
	TimeStamp       int64
	ProviderID      GUID
	EventDescriptor EventDescriptor
	ProcessorTime   uint64
	ActivityID      GUID
}

// EventRecord mirrors EVENT_RECORD in evntcons.h (112 bytes on amd64).
type EventRecord struct {
	EventHeader       EventHeader
	BufferContext     EtwBufferContext
	ExtendedDataCount uint16
	UserDataLength    uint16
	ExtendedData      uintptr
	UserData          *byte
	UserContext       uintptr
}

// Compile-time C-ABI assertions matching docs/win32_contracts.md.
const (
	_ = unsafe.Sizeof(GUID{}) - 16
	_ = 16 - unsafe.Sizeof(GUID{})

	_ = unsafe.Sizeof(EventDescriptor{}) - 16
	_ = 16 - unsafe.Sizeof(EventDescriptor{})
	_ = unsafe.Offsetof(EventDescriptor{}.Task) - 6
	_ = 6 - unsafe.Offsetof(EventDescriptor{}.Task)
	_ = unsafe.Offsetof(EventDescriptor{}.Keyword) - 8
	_ = 8 - unsafe.Offsetof(EventDescriptor{}.Keyword)

	_ = unsafe.Sizeof(EtwBufferContext{}) - 4
	_ = 4 - unsafe.Sizeof(EtwBufferContext{})
	_ = unsafe.Offsetof(EtwBufferContext{}.LoggerID) - 2
	_ = 2 - unsafe.Offsetof(EtwBufferContext{}.LoggerID)

	_ = unsafe.Sizeof(EventHeader{}) - 80
	_ = 80 - unsafe.Sizeof(EventHeader{})
	_ = unsafe.Offsetof(EventHeader{}.ProcessID) - 12
	_ = 12 - unsafe.Offsetof(EventHeader{}.ProcessID)
	_ = unsafe.Offsetof(EventHeader{}.TimeStamp) - 16
	_ = 16 - unsafe.Offsetof(EventHeader{}.TimeStamp)
	_ = unsafe.Offsetof(EventHeader{}.ProviderID) - 24
	_ = 24 - unsafe.Offsetof(EventHeader{}.ProviderID)
	_ = unsafe.Offsetof(EventHeader{}.EventDescriptor) - 40
	_ = 40 - unsafe.Offsetof(EventHeader{}.EventDescriptor)
	_ = unsafe.Offsetof(EventHeader{}.ProcessorTime) - 56
	_ = 56 - unsafe.Offsetof(EventHeader{}.ProcessorTime)
	_ = unsafe.Offsetof(EventHeader{}.ActivityID) - 64
	_ = 64 - unsafe.Offsetof(EventHeader{}.ActivityID)

	_ = unsafe.Sizeof(EventRecord{}) - 112
	_ = 112 - unsafe.Sizeof(EventRecord{})
	_ = unsafe.Offsetof(EventRecord{}.BufferContext) - 80
	_ = 80 - unsafe.Offsetof(EventRecord{}.BufferContext)
	_ = unsafe.Offsetof(EventRecord{}.ExtendedDataCount) - 84
	_ = 84 - unsafe.Offsetof(EventRecord{}.ExtendedDataCount)
	_ = unsafe.Offsetof(EventRecord{}.UserDataLength) - 86
	_ = 86 - unsafe.Offsetof(EventRecord{}.UserDataLength)
	_ = unsafe.Offsetof(EventRecord{}.ExtendedData) - 88
	_ = 88 - unsafe.Offsetof(EventRecord{}.ExtendedData)
	_ = unsafe.Offsetof(EventRecord{}.UserData) - 96
	_ = 96 - unsafe.Offsetof(EventRecord{}.UserData)
	_ = unsafe.Offsetof(EventRecord{}.UserContext) - 104
	_ = 104 - unsafe.Offsetof(EventRecord{}.UserContext)
)
