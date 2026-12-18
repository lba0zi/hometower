package store

import (
	"context"
)

// SetEmergencyStopCoordinator registers the emergency-stop check and
// cancellation registration on this store. The control manager calls it so an
// onboarding manager sharing the same ledger is coordinated even when it was
// constructed before the control gate.
func (s *Store) SetEmergencyStopCoordinator(active func() bool, register func(context.Context) (context.Context, func(), error)) {
	s.coordMu.Lock()
	defer s.coordMu.Unlock()
	s.stopCoordActive = active
	s.stopCoordRegister = register
}

// EmergencyStopCoordinator returns the shared emergency-stop check and
// registration functions, if any.
func (s *Store) EmergencyStopCoordinator() (func() bool, func(context.Context) (context.Context, func(), error)) {
	s.coordMu.RLock()
	defer s.coordMu.RUnlock()
	return s.stopCoordActive, s.stopCoordRegister
}
