package portmonitor

// naabu's library does not fingerprint services (its service discovery is
// not implemented), so the monitor labels a port with the service usually
// found on it. The dashboard shows this as a hint, not as a detected banner.
var wellKnownServices = map[int]string{
	21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 53: "dns", 79: "finger",
	80: "http", 81: "http-alt", 88: "kerberos", 106: "pop3pw", 110: "pop3",
	111: "rpcbind", 113: "ident", 119: "nntp", 135: "msrpc", 139: "netbios-ssn",
	143: "imap", 179: "bgp", 199: "smux", 389: "ldap", 427: "svrloc", 443: "https",
	444: "snpp", 445: "smb", 465: "smtps", 513: "rlogin", 514: "rsh", 515: "printer",
	543: "klogin", 544: "kshell", 548: "afp", 554: "rtsp", 587: "submission",
	631: "ipp", 636: "ldaps", 646: "ldp", 873: "rsync", 990: "ftps", 993: "imaps",
	995: "pop3s", 1025: "msrpc-alt", 1080: "socks", 1433: "mssql", 1521: "oracle",
	1723: "pptp", 1883: "mqtt", 1900: "upnp", 2000: "cisco-sccp", 2049: "nfs",
	2082: "cpanel", 2083: "cpanel-ssl", 2086: "whm", 2087: "whm-ssl", 2121: "ftp-alt",
	2375: "docker", 2376: "docker-tls", 2379: "etcd", 3000: "http-dev", 3128: "squid-proxy",
	3306: "mysql", 3389: "rdp", 3986: "mapper-ws", 4443: "https-alt", 4899: "radmin",
	5000: "http-alt", 5009: "airport-admin", 5051: "ida-agent", 5060: "sip", 5101: "admdog",
	5190: "aol", 5357: "wsdapi", 5432: "postgresql", 5601: "kibana", 5631: "pcanywhere",
	5666: "nrpe", 5800: "vnc-http", 5900: "vnc", 5984: "couchdb", 5985: "winrm",
	5986: "winrm-https", 6000: "x11", 6001: "x11", 6379: "redis", 6443: "kubernetes-api",
	7001: "weblogic", 7070: "realserver", 8000: "http-alt", 8008: "http-alt",
	8009: "ajp13", 8080: "http-proxy", 8081: "http-alt", 8088: "http-alt", 8089: "splunkd",
	8291: "winbox", 8443: "https-alt", 8728: "mikrotik-api", 8880: "http-alt", 8888: "http-alt",
	9000: "http-alt", 9090: "http-alt", 9100: "jetdirect", 9200: "elasticsearch",
	9300: "elasticsearch-node", 9443: "https-alt", 9999: "abyss", 10000: "webmin",
	10250: "kubelet", 11211: "memcached", 27017: "mongodb", 32768: "filenet-tms",
}

// ServiceName is the service usually found on port ("" when unknown).
func ServiceName(port int) string {
	return wellKnownServices[port]
}
