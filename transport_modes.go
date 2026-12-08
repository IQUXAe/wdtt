package main

func (relay *deviceWGRelay) dispatchPacket(packet []byte) {
	relay.mu.Lock()
	defer relay.mu.Unlock()
	chosen := relay.nextAttachmentLocked()
	if chosen != nil {
		chosen.offerData(append([]byte(nil), packet...))
	}
}
