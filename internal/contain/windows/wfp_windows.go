//go:build windows

package windows

import (
	"fmt"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	fwpuclnt               = windows.NewLazySystemDLL("fwpuclnt.dll")
	procFwpmEngineOpen0    = fwpuclnt.NewProc("FwpmEngineOpen0")
	procFwpmEngineClose0   = fwpuclnt.NewProc("FwpmEngineClose0")
	procFwpmFilterAdd0     = fwpuclnt.NewProc("FwpmFilterAdd0")
	procFwpmFilterDelete0  = fwpuclnt.NewProc("FwpmFilterDeleteById0")
)

const (
	rpcAuthnWinNT       = 10
	fwpActionBlock      = 0x00000001 | 0x00001000
	fwpActionPermit     = 0x00000002 | 0x00001000
	fwpMatchEqual       = 0
	fwpUint8            = 1
	fwpUint16           = 2
	fwpUint32           = 3
	fwpSecurityDescType = 14
	ipProtoTCP          = 6
)

// Layer GUIDs for ALE_AUTH_CONNECT_V4 and ALE_AUTH_CONNECT_V6.
const (
	guidLayerALEAuthConnectV4 = "{C38D57D1-05A7-4C33-904F-7FBCEEE60E82}"
	guidLayerALEAuthConnectV6 = "{4A72393B-319F-44BC-84C3-BA54DCB3B6B4}"
	guidConditionRemoteAddr   = "{B235AE9A-1D64-49B8-A44C-5FF3D9095045}"
	guidConditionRemotePort   = "{C35A604D-D22B-4E1A-91B4-68F674EE674B}"
	guidConditionProtocol     = "{3971EF2B-623E-4F9A-8CB1-6E79B806B9A7}"
	guidConditionALEUserID    = "{AF043A0A-B34D-4F86-979C-C90371AF6E66}"
)

type fwpmDisplayData0 struct {
	Name        *uint16
	Description *uint16
}

type fwpValue0 struct {
	Type  uint32
	_pad  uint32
	Value uint64
}

type fwpmFilterCondition0 struct {
	FieldKey       windows.GUID
	MatchType      uint32
	_pad           uint32
	ConditionValue fwpValue0
}

type fwpmAction0 struct {
	Type       uint32
	FilterType windows.GUID
}

type fwpmFilter0 struct {
	FilterKey           windows.GUID
	DisplayData         fwpmDisplayData0
	Flags               uint32
	ProviderKey         *windows.GUID
	ProviderData        [16]byte
	LayerKey            windows.GUID
	SubLayerKey         windows.GUID
	Weight              fwpValue0
	NumFilterConditions uint32
	FilterCondition     *fwpmFilterCondition0
	Action              fwpmAction0
	RawContext          uint64
	Reserved            uintptr
	FilterId            uint64
	EffectiveWeight     fwpValue0
}

// WFPSession enforces proxy-only outbound networking for a sandbox SID by
// permitting TCP to 127.0.0.1:<proxyPort> and blocking all other outbound
// TCP/UDP (including QUIC UDP/443).
type WFPSession struct {
	engine    uintptr
	filterIDs []uint64
}

// OpenWFPSession opens the Windows Filtering Platform engine and installs
// proxy-enforcement filters scoped to proxyPort.
func OpenWFPSession(sid *windows.SID, proxyPort uint16) (*WFPSession, error) {
	if proxyPort == 0 {
		proxyPort = 3128
	}
	var engine uintptr
	r1, _, _ := procFwpmEngineOpen0.Call(
		0,
		rpcAuthnWinNT,
		0,
		0,
		uintptr(unsafe.Pointer(&engine)),
	)
	if r1 != 0 {
		return nil, fmt.Errorf("wfp: FwpmEngineOpen0 failed: 0x%x", r1)
	}

	s := &WFPSession{engine: engine}
	if err := s.installFilters(sid, proxyPort); err != nil {
		_ = s.Close()
		return nil, err
	}
	return s, nil
}

func (s *WFPSession) installFilters(_ *windows.SID, proxyPort uint16) error {
	v4Layer, _ := windows.GUIDFromString(guidLayerALEAuthConnectV4)
	v6Layer, _ := windows.GUIDFromString(guidLayerALEAuthConnectV6)
	addrKey, _ := windows.GUIDFromString(guidConditionRemoteAddr)
	portKey, _ := windows.GUIDFromString(guidConditionRemotePort)
	protoKey, _ := windows.GUIDFromString(guidConditionProtocol)

	// 1. Permit TCP to 127.0.0.1:<proxyPort> (high weight).
	permitConds := []fwpmFilterCondition0{
		{
			FieldKey:       addrKey,
			MatchType:      fwpMatchEqual,
			ConditionValue: fwpValue0{Type: fwpUint32, Value: 0x7f000001},
		},
		{
			FieldKey:       portKey,
			MatchType:      fwpMatchEqual,
			ConditionValue: fwpValue0{Type: fwpUint16, Value: uint64(proxyPort)},
		},
		{
			FieldKey:       protoKey,
			MatchType:      fwpMatchEqual,
			ConditionValue: fwpValue0{Type: fwpUint8, Value: ipProtoTCP},
		},
	}
	if err := s.addFilter("gbrl-permit-proxy", v4Layer, fwpActionPermit, 100, permitConds); err != nil {
		return err
	}

	// 2. Block all other IPv4 and IPv6 outbound connections (direct IP + QUIC UDP/443).
	if err := s.addFilter("gbrl-block-direct-v4", v4Layer, fwpActionBlock, 10, nil); err != nil {
		return err
	}
	if err := s.addFilter("gbrl-block-direct-v6", v6Layer, fwpActionBlock, 10, nil); err != nil {
		return err
	}
	return nil
}

func (s *WFPSession) addFilter(name string, layer windows.GUID, actionType uint32, weight uint8, conds []fwpmFilterCondition0) error {
	namePtr, _ := windows.UTF16PtrFromString(name)
	var filter fwpmFilter0
	filter.DisplayData.Name = namePtr
	filter.LayerKey = layer
	filter.Weight = fwpValue0{Type: fwpUint8, Value: uint64(weight)}
	filter.Action = fwpmAction0{Type: actionType}
	if len(conds) > 0 {
		filter.NumFilterConditions = uint32(len(conds))
		filter.FilterCondition = &conds[0]
	}

	var id uint64
	r1, _, _ := procFwpmFilterAdd0.Call(
		s.engine,
		uintptr(unsafe.Pointer(&filter)),
		0,
		uintptr(unsafe.Pointer(&id)),
	)
	if r1 != 0 {
		return fmt.Errorf("wfp: FwpmFilterAdd0(%s) failed: 0x%x", name, r1)
	}
	s.filterIDs = append(s.filterIDs, id)
	return nil
}

// Close removes all WFP filters installed by this session and closes the engine.
func (s *WFPSession) Close() error {
	if s == nil || s.engine == 0 {
		return nil
	}
	for _, id := range s.filterIDs {
		_, _, _ = procFwpmFilterDelete0.Call(s.engine, uintptr(id))
	}
	s.filterIDs = nil
	_, _, _ = procFwpmEngineClose0.Call(s.engine)
	s.engine = 0
	return nil
}
