package keyring

import "os"

// lookupOSEnv is a thin indirection so the probe stays testable.
func lookupOSEnv(key string) (string, bool) { return os.LookupEnv(key) }
