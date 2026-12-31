package xrayschema

import "strings"

func outbound() *node {
	protocols := map[string]*node{
		"vless":       vlessSettings(),
		"vmess":       vmessSettings(),
		"trojan":      trojanSettings(),
		"shadowsocks": shadowsocksSettings(),
		"socks":       socksSettings(),
		"http":        httpSettings(),
		"hysteria":    hysteriaSettings(),
		"wireguard":   wireguardSettings(),
		"freedom":     freedomSettings(),
	}
	return obj(
		f("protocol", enumOf(false, "vless", "vmess", "trojan", "shadowsocks", "socks", "http", "hysteria", "wireguard", "freedom")),
		f("tag", text()),
		f("settings", obj()),
		f("streamSettings", streamSettings()),
		f("mux", obj(
			f("enabled", boolean()), f("concurrency", bnum(-1, 128)),

			f("xudpConcurrency", droppedFirst()), f("xudpProxyUDP443", droppedFirst()),
		)),
	).withVariant("protocol", "settings", protocols).postChecked(socksOverEarlyData)
}

func socksOverEarlyData(v *val) (string, string) {
	proto := memberOf(v, "protocol")
	ss := memberOf(v, "streamSettings")
	if proto == nil || proto.k != 's' || !strings.EqualFold(proto.s, "socks") {
		return "", ""
	}
	m := memberOf(ss, "method")
	if m == nil || m.k != 's' || m.s != "ws" {
		return "", ""
	}
	p := memberOf(memberOf(ss, "wsSettings"), "path")
	if p != nil && p.k == 's' && strings.Contains(p.s, "?") {
		return ".streamSettings.wsSettings.path", "a socks exit over ws cannot have a query in the path: ?ed= makes the connection panic before its first write"
	}
	return "", ""
}

func vlessSettings() *node {
	user := obj(f("id", uuidText()), f("flow", flow()), f("encryption", vlessEncryption()), f("level", dropped()), f("email", dropped()))
	return obj(
		f("address", host()), f("port", port()), f("level", dropped()), f("email", dropped()), f("id", uuidText()),
		f("flow", flow()), f("encryption", vlessEncryption()),
		f("vnext", arrN(1, 1, obj(f("address", host()), f("port", port()), f("users", arrN(1, 1, user))))),
	)
}

func flow() *node { return enumOf(true, "xtls-rprx-vision", "xtls-rprx-vision-udp443") }

func vlessEncryption() *node { return enumOf(true, "none") }

func vmessSettings() *node {
	sec := enumOf(true, "auto", "aes-128-gcm", "chacha20-poly1305", "none", "zero")
	user := obj(f("id", uuidText()), f("security", sec), f("level", dropped()), f("email", dropped()), f("alterId", droppedZero()))
	return obj(
		f("address", host()), f("port", port()), f("level", dropped()), f("email", dropped()), f("id", uuidText()),
		f("security", sec), f("alterId", droppedZero()),
		f("vnext", arrN(1, 1, obj(f("address", host()), f("port", port()), f("users", arrN(1, 1, user))))),
	)
}

func trojanSettings() *node {
	server := obj(f("address", host()), f("port", port()), f("level", dropped()), f("email", dropped()), f("password", text()))
	return obj(
		f("address", host()), f("port", port()), f("level", dropped()), f("email", dropped()), f("password", text()),
		f("servers", arrN(1, 1, server)),
	)
}

func shadowsocksMethods() *node {
	return enumOf(false,
		"aes-128-gcm", "aead_aes_128_gcm=aead_aes_128_gcm", "aes-256-gcm", "aead_aes_256_gcm=aead_aes_256_gcm",
		"chacha20-poly1305", "aead_chacha20_poly1305=aead_chacha20_poly1305", "chacha20-ietf-poly1305",
		"xchacha20-poly1305", "aead_xchacha20_poly1305=aead_xchacha20_poly1305", "xchacha20-ietf-poly1305",
		"2022-blake3-aes-128-gcm", "2022-blake3-aes-256-gcm", "2022-blake3-chacha20-poly1305",
	)
}

func shadowsocksSettings() *node {
	server := obj(f("address", host()), f("port", port()), f("level", dropped()), f("email", dropped()),
		f("method", shadowsocksMethods()), f("password", text()), f("ota", dropped()))
	return obj(
		f("address", host()), f("port", port()), f("level", dropped()), f("email", dropped()),
		f("method", shadowsocksMethods()), f("password", text()), f("ota", dropped()),
		f("servers", arrN(1, 1, server)),
	)
}

func socksSettings() *node {
	user := obj(f("user", text()), f("pass", text()), f("level", dropped()), f("email", dropped()))
	return obj(
		f("address", host()), f("port", port()), f("level", dropped()), f("email", dropped()),
		f("user", text()), f("pass", text()),
		f("servers", arrN(1, 1, obj(f("address", host()), f("port", port()), f("users", arrN(1, 1, user))))),
	)
}

func httpSettings() *node { return socksSettings() }

func hysteriaSettings() *node {
	return obj(f("version", bnum(2, 2)), f("address", host()), f("port", port()))
}

func wireguardSettings() *node {
	peer := obj(f("publicKey", key32()), f("preSharedKey", key32()), f("endpoint", hostPort()), f("keepAlive", bnum(0, 600)),
		f("allowedIPs", arrN(1, 8, prefixOnly())))
	return obj(
		f("noKernelTun", boolean()), f("secretKey", key32()), f("address", arrN(1, 8, ipOrPrefix())),
		f("peers", arrN(1, 1, peer)), f("mtu", bnum(1280, 1420)), f("reserved", arrN(3, 3, bnum(0, 255))),
	).forcing("noKernelTun").needing("peers")
}

func freedomSettings() *node {
	return obj(
		f("fragment", obj(
			f("packets", oneOf(enumOf(false, "tlshello"), brangeStr(1, 10))),
			f("length", brange(1, 1500)), f("interval", brange(0, 100)),
		)),
		f("domainStrategy", dropped()), f("targetStrategy", dropped()), f("userLevel", dropped()),
	)
}

func streamSettings() *node {
	return obj(
		f("method", transportEnum()),
		f("security", enumOf(false, "none=none", "tls", "reality")),
		f("finalmask", finalmask()),
		f("tlsSettings", tlsSettings()),
		f("realitySettings", realitySettings()),
		f("rawSettings", rawSettings()),
		f("xhttpSettings", xhttpSettings()),
		f("grpcSettings", grpcSettings()),
		f("wsSettings", obj(f("host", httpHost()), f("path", path()), f("headers", headers()))),
		f("hysteriaSettings", obj(f("version", bnum(2, 2)), f("auth", text()))),
		f("sockopt", obj(f("dialerProxy", dialerTag()), f("domainStrategy", dropped()), f("tcpNoDelay", dropped()))),
	).aliased("method", "network").
		aliased("rawSettings", "tcpSettings").
		aliased("xhttpSettings", "splithttpSettings")
}

func transportEnum() *node {
	return enumOf(false,
		"raw=raw", "tcp=raw", "xhttp=xhttp", "splithttp=xhttp", "kcp=kcp", "mkcp=kcp",
		"grpc", "ws=ws", "websocket=ws", "httpupgrade", "hysteria",
	).softening("kcp", "httpupgrade")
}

func tlsSettings() *node {
	return obj(
		f("serverName", host()),
		f("alpn", arrN(1, 3, enumOf(true, "h2", "http/1.1", "h3"))),
		f("fingerprint", enumOf(true, "chrome", "firefox", "safari", "ios", "android", "edge", "360", "qq", "random", "randomized", "randomizednoalpn")),
		f("pinnedPeerCertSha256", pins()),
	)
}

func realitySettings() *node {
	return obj(
		f("serverName", host()),
		f("fingerprint", enumOf(true, "chrome", "firefox", "safari", "ios", "android", "edge", "360", "qq", "random", "randomized", "randomizednoalpn")),
		f("publicKey", key32URL()), f("password", key32URL()), f("shortId", shortID()), f("spiderX", spiderX()),
	)
}

func rawSettings() *node {
	req := obj(
		f("version", enumOf(true, "1.0", "1.1")), f("method", enumOf(true, "GET", "POST")),
		f("path", arrN(1, 8, path())), f("headers", headersMulti()),
	)

	return obj(f("header", obj(f("type", enumOf(true, "none", "http")), f("request", req), f("response", dropped()))))
}

func xhttpSettings() *node {

	extra := obj(f("headers", headers()), f("noGRPCHeader", boolean()), f("xPaddingBytes", brange(1, 2000)),
		f("scMaxEachPostBytes", brange(16384, 1000000)))
	return obj(
		f("host", httpHost()), f("path", path()), f("mode", enumOf(true, "auto", "packet-up", "stream-up", "stream-one")),
		f("headers", headers()), f("noGRPCHeader", boolean()), f("xPaddingBytes", brange(1, 2000)),
		f("scMaxEachPostBytes", brange(16384, 1000000)), f("extra", extra),
	)
}

func grpcSettings() *node {
	return obj(
		f("authority", text()), f("serviceName", text()), f("permit_without_stream", boolean()),
		f("idle_timeout", bnum(0, 3600)), f("health_check_timeout", bnum(0, 3600)), f("initial_windows_size", bnum(0, 0)),
	)
}

func finalmask() *node {
	item := obj(f("type", enumOf(true, "salamander", "udphop")), f("settings", obj())).withVariant("type", "settings", map[string]*node{
		"salamander": obj(f("password", text())),
		"udphop": obj(
			f("mode", enumOf(true, "intervalRemote")), f("interval", brange(5, 600)), f("remotePorts", brange(1, 65535)),
		),
	})
	return obj(f("udp", arrN(0, 2, item))).postChecked(maskOrder)
}

func maskOrder(v *val) (string, string) {
	udp := memberOf(v, "udp")
	if udp == nil || udp.k != 'a' {
		return "", ""
	}
	last := -1
	for _, it := range udp.items {
		t := memberOf(it, "type")
		if t == nil || t.k != 's' {
			continue
		}
		rank := map[string]int{"salamander": 0, "udphop": 1}
		r, ok := rank[strings.ToLower(t.s)]
		if !ok {
			continue
		}
		if r <= last {
			return ".udp", "the masks must be one salamander and then one udphop, in that order: the release writes the list in reverse, and the hop must dial"
		}
		last = r
	}
	return "", ""
}

func statefulRules() statefulSet {
	return statefulSet{
		protocols: map[string]bool{
			"vless": false, "vmess": false, "trojan": false, "shadowsocks": false, "socks": false,
			"http": true, "freedom": false, "hysteria": true, "wireguard": true,
		},
		transports: map[string]transportState{
			"raw": never, "kcp": never, "ws": never, "httpupgrade": never, "grpc": always,
			"hysteria": always, "xhttp": withH3,
		},
	}
}
