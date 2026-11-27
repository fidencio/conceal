// SPDX-License-Identifier: Apache-2.0

//go:build !linux

package main

import "fmt"

func memoryAuthFile([]byte) (string, func(), error) {
	return "", nil, fmt.Errorf("worker registry credentials require Linux anonymous memory")
}
