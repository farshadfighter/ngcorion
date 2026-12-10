//go:build !windows && !linux

package main

func platformCommand() (bool, error) { return false, nil }
