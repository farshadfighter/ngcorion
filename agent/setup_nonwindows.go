//go:build !windows

package main

func platformCommand() (bool, error) { return false, nil }
