package main

import (
	"golang.org/x/sys/windows"
	"net"
	"syscall"
	"testing"
)

type testSocketControl struct{ handle windows.Handle }

func (s testSocketControl) Control(fn func(uintptr)) error { fn(uintptr(s.handle)); return nil }
func (s testSocketControl) Read(func(uintptr) bool) error  { panic("not used") }
func (s testSocketControl) Write(func(uintptr) bool) error { panic("not used") }

var _ syscall.RawConn = testSocketControl{}

func TestWindowsVpnRequiresPhysicalUnderlay(t *testing.T) {
	savedV4, savedResolver := *underlayV4, deviceSystemResolver
	defer func() { *underlayV4, deviceSystemResolver = savedV4, savedResolver }()
	*underlayV4 = 0
	if err := preparePlatformNetwork(); err == nil {
		t.Fatal("VPN accepted without physical underlay")
	}
}

func TestWindowsUnderlaySocketOptionWithoutSendingTraffic(t *testing.T) {
	interfaces, err := net.Interfaces()
	if err != nil {
		t.Fatal(err)
	}
	var index uint
	for _, item := range interfaces {
		if item.Flags&net.FlagUp != 0 {
			index = uint(item.Index)
			break
		}
	}
	if index == 0 {
		t.Fatal("no interface for socket option acceptance")
	}
	saved := *underlayV4
	*underlayV4 = index
	defer func() { *underlayV4 = saved }()
	for _, kind := range []int{windows.SOCK_STREAM, windows.SOCK_DGRAM} {
		fd, err := windows.Socket(windows.AF_INET, kind, 0)
		if err != nil {
			t.Fatal(err)
		}
		func() {
			defer windows.Closesocket(fd)
			if err := externalControl("tcp4", "192.0.2.1:443", testSocketControl{fd}); err != nil {
				t.Fatal(err)
			}
			actual, err := windows.GetsockoptInt(fd, windows.IPPROTO_IP, ipUnicastIF)
			if err != nil || uint(actual) != index {
				t.Fatalf("getsockopt index=%d want=%d err=%v", actual, index, err)
			}
		}()
	}
}

func TestWindowsExternalIPv6FailsClosedWithoutInterface(t *testing.T) {
	saved := *underlayV6
	*underlayV6 = 0
	defer func() { *underlayV6 = saved }()
	// No system call is made for a disabled family.
	if err := externalControl("tcp6", "[2001:db8::1]:443", testSocketControl{}); err == nil {
		t.Fatal("IPv6 bypass accepted without underlay")
	}
}
