//go:build ios

package cachefile

// The foreground app may be suspended while its extension still uses the shared cache.
// Its transient Core must not hold bbolt's lifetime file lock in the App Group.
func DisablePersistence() {
	initOnce.Do(func() { defaultCache = &CacheFile{} })
}
