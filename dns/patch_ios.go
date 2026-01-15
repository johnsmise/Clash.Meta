//go:build ios

package dns

import "github.com/metacubex/mihomo/component/resolver"

func FlushCacheWithDefaultResolver() {
	resolver.ClearCache()
	resolver.ResetConnection()
}

func UpdateSystemDNS(addr []string) {
}

