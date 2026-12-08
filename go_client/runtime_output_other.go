//go:build !windows

package main

func configurePlatformLogs()                              {}
func configurePlatformTelemetry(*Dispatcher, int)         {}
func observePlatformServerConfig(*Dispatcher, string)     {}
func reportPlatformServerRejection(string)                {}
func validatePlatformWGEndpoint(string) error             { return nil }
func configurePlatformRouting(value *systemRouting) error { return validateSystemRouting(value) }
