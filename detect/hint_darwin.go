// SPDX-FileCopyrightText: 2026 Brice Arnould
//
// SPDX-License-Identifier: MIT OR Apache-2.0

// hint_darwin.go: macOS HID++ permission remediation hint.
//
// HID enumeration and attach callbacks need no TCC grant, but opening a
// keyboard or mouse HID node to send HID++ reports is gated on Input
// Monitoring permission.

package detect

const permissionRemediation = "grant this terminal Input Monitoring access (System Settings → Privacy & Security → Input Monitoring)"
