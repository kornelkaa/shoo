//go:build !windows

package main

import "os"

// dataBase is the folder shoo's own folder is in.
func dataBase() (string, error) { return os.UserConfigDir() }
