package main

import (
	"fmt"
	"sort"
	"strconv"
	"strings"
)

// services names the TCP ports portlight knows, and is the port set "common".
// The list is written for this project: services people run, and services nobody should expose.
var services = map[int]string{
	21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 53: "dns", 80: "http", 81: "http-alt", 88: "kerberos",
	102: "s7comm", 110: "pop3", 111: "rpcbind", 135: "msrpc", 139: "netbios-ssn", 143: "imap", 179: "bgp",
	389: "ldap", 443: "https", 445: "smb", 464: "kpasswd", 465: "smtps", 502: "modbus", 512: "rexec",
	513: "rlogin", 514: "rsh", 515: "lpd", 548: "afp", 554: "rtsp", 587: "submission", 631: "ipp",
	636: "ldaps", 873: "rsync", 990: "ftps", 993: "imaps", 995: "pop3s", 1080: "socks", 1099: "java-rmi",
	1194: "openvpn", 1433: "mssql", 1521: "oracle", 1723: "pptp", 1883: "mqtt", 2049: "nfs",
	2181: "zookeeper", 2222: "ssh-alt", 2375: "docker", 2376: "docker-tls", 2379: "etcd", 2380: "etcd-peer",
	3000: "http-alt", 3128: "http-proxy", 3260: "iscsi", 3268: "ldap-gc", 3269: "ldaps-gc", 3306: "mysql",
	3389: "rdp", 3690: "svn", 4369: "epmd", 4646: "nomad", 4840: "opc-ua", 4848: "glassfish-admin",
	5000: "http-alt", 5005: "jdwp", 5060: "sip", 5061: "sips", 5357: "wsdapi", 5432: "postgresql",
	5555: "adb", 5601: "kibana", 5671: "amqps", 5672: "amqp", 5900: "vnc", 5901: "vnc-1", 5984: "couchdb",
	5985: "winrm", 5986: "winrm-tls", 6000: "x11", 6333: "qdrant", 6379: "redis", 6443: "kubernetes-api",
	6667: "irc", 7001: "weblogic", 7474: "neo4j", 7547: "cwmp", 7687: "neo4j-bolt", 8000: "http-alt",
	8008: "http-alt", 8009: "ajp13", 8080: "http-alt", 8081: "http-alt", 8086: "influxdb", 8088: "http-alt",
	8123: "clickhouse", 8161: "activemq-admin", 8200: "vault", 8291: "winbox", 8443: "https-alt",
	8500: "consul", 8883: "mqtts", 8888: "http-alt", 8983: "solr", 9000: "http-alt", 9042: "cassandra",
	9090: "http-alt", 9092: "kafka", 9100: "jetdirect", 9200: "elasticsearch", 9300: "elasticsearch-nodes",
	9418: "git", 9443: "https-alt", 10000: "webmin", 10250: "kubelet", 10255: "kubelet-readonly",
	11211: "memcached", 11434: "ollama", 15672: "rabbitmq-admin", 20000: "dnp3", 25565: "minecraft",
	26257: "cockroachdb", 27017: "mongodb", 27018: "mongodb", 44818: "ethernet-ip", 61616: "activemq",
}

// sets are the named groups that -p and -allow accept next to numbers and ranges.
var sets = map[string][]int{
	"web":    {80, 81, 443, 3000, 5000, 8000, 8008, 8080, 8081, 8088, 8443, 8888, 9000, 9090, 9443},
	"db":     {1433, 1521, 3306, 5432, 5984, 6333, 6379, 7474, 7687, 8086, 8123, 9042, 9200, 9300, 11211, 26257, 27017, 27018},
	"mail":   {25, 110, 143, 465, 587, 993, 995},
	"remote": {22, 23, 512, 513, 514, 2222, 3389, 5555, 5900, 5901, 5985, 5986, 6000},
	"files":  {21, 111, 139, 445, 548, 873, 990, 2049, 3260},
	"infra":  {2181, 2375, 2376, 2379, 2380, 4369, 4646, 5601, 5671, 5672, 6443, 8200, 8500, 8883, 8983, 9092, 10250, 10255, 11434, 15672, 61616},
	"ics":    {102, 502, 4840, 20000, 44818},
}

// parsePorts turns "22,80,8000-8100,db" into a sorted list without repeats.
func parsePorts(spec string) ([]int, error) {
	var want [65536]bool
	for _, item := range strings.Split(spec, ",") {
		item = strings.TrimSpace(item)
		switch {
		case item == "":
		case item == "all":
			for p := 1; p <= 65535; p++ {
				want[p] = true
			}
		case item == "common":
			for p := range services {
				want[p] = true
			}
		case sets[item] != nil:
			for _, p := range sets[item] {
				want[p] = true
			}
		default:
			first, last, isRange := strings.Cut(item, "-")
			lo, err := strconv.Atoi(first)
			hi := lo
			if err == nil && isRange {
				hi, err = strconv.Atoi(last)
			}
			if err != nil || lo < 1 || hi > 65535 || lo > hi {
				return nil, fmt.Errorf("%q is not a port, a range such as 8000-8100, or one of: all, common, %s", item, strings.Join(setNames(), ", "))
			}
			for p := lo; p <= hi; p++ {
				want[p] = true
			}
		}
	}
	var ports []int
	for p, ok := range want {
		if ok {
			ports = append(ports, p)
		}
	}
	if len(ports) == 0 {
		return nil, fmt.Errorf("no ports given")
	}
	return ports, nil
}

func setNames() []string {
	names := make([]string, 0, len(sets))
	for name := range sets {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}
