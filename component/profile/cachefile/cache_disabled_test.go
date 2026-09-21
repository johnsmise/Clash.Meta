package cachefile

import "testing"

func TestDisabledCacheCanBeFlushedAndClosed(t *testing.T) {
	cache := &CacheFile{}
	for _, store := range []*FakeIpStore{cache.FakeIpStore(), cache.FakeIpStore6()} {
		if err := store.FlushFakeIP(); err != nil {
			t.Fatalf("flush disabled cache: %v", err)
		}
	}
	if err := cache.Close(); err != nil {
		t.Fatalf("close disabled cache: %v", err)
	}
}
