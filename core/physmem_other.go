//go:build unix && !darwin && !linux

package core

func physicalMemoryBytes() uint64 { return 0 }
