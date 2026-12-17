//go:build windows

package main

// terminalDevice is the console. PowerShell runs the installer in a console that standard input already is.
const terminalDevice = "CONIN$"
