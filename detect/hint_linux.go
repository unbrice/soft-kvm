// SPDX-FileCopyrightText: 2026 Brice Arnould
//
// SPDX-License-Identifier: MIT OR Apache-2.0

// hint_linux.go: Linux HID++ permission remediation hint.
//
// Passive netlink uevent watching needs no extra permissions, but /dev/hidraw*
// nodes are root-only by default and the HID++ probe, arrival checks, and
// changeHost sends open them O_RDWR.

package detect

const permissionRemediation = "grant write access to the hidraw node: a udev rule with TAG+=\"uaccess\", or a group, as Solaar's packaging does"
