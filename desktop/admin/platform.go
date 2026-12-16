package main

import "runtime"

func isMac() bool { return runtime.GOOS == "darwin" }
