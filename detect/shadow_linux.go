// SPDX-FileCopyrightText: 2026 Brice Arnould
//
// SPDX-License-Identifier: MIT OR Apache-2.0

// shadow_linux.go: kernelShadow detection for Linux hid-logitech-dj shadows.
//
// The logitech-djreceiver driver creates one virtual hidraw node per
// receiver-paired peripheral, nested under the receiver's HID device in sysfs.
// Those shadow nodes accept HID++ writes but never relay replies back to
// userspace, and they persist for the lifetime of the pairing rather than the
// radio link; paired devices are reached through the receiver's pairing slots
// instead.

package detect

import (
	"path/filepath"
	"regexp"
)

// hidDeviceComponent matches one hid bus device in a sysfs path, e.g.
// "/0003:046D:C52B.0004".
var hidDeviceComponent = regexp.MustCompile(`/[0-9A-Fa-f]{4}:[0-9A-Fa-f]{4}:[0-9A-Fa-f]{4}\.`)

// kernelShadow reports whether the hidraw node at path is a kernel-created
// virtual node for a receiver-paired peripheral: its hid device is nested
// under another hid device (the receiver). Wired and Bluetooth devices have
// exactly one hid device component in their sysfs path.
func kernelShadow(path string) bool {
	real, err := filepath.EvalSymlinks(
		filepath.Join("/sys/class/hidraw", filepath.Base(path), "device"))
	if err != nil {
		return false
	}
	return len(hidDeviceComponent.FindAllStringIndex(real, 2)) >= 2
}
