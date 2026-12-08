package main

import "errors"

const (
	experimentAuto     = "auto"
	experimentStandard = "standard"
)

func validateTransportExperiment(value string) error {
	switch value {
	case experimentAuto, experimentStandard, "uplink":
		return nil
	}
	return errors.New("unknown transport mode")
}

func (d *Dispatcher) isUserPacket(p []byte) bool { return isWireGuardUserDataPacket(p) }
