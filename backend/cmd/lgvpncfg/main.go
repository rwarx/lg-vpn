// Command lgvpncfg is a small offline helper: it converts one proxy URI
// (VLESS, VMess, Trojan, Shadowsocks, Hysteria2, TUIC, SOCKS or HTTP) into a
// sing-box configuration. It is used by the on-device proof of concept and by
// the installer's self-test.
//
// The URI is read from stdin (or -uri-file) so credentials never appear in the
// process list.
package main

import (
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

	"lgvpn/internal/importer"
	"lgvpn/internal/model"
	"lgvpn/internal/sb"
)

func main() {
	var (
		out     = flag.String("out", "", "output file (default stdout)")
		uriFile = flag.String("uri-file", "", "file with a proxy URI (default stdin)")
		tun     = flag.String("tun", sb.DefaultTunName, "tun interface name")
		addr    = flag.String("addr", sb.DefaultTunAddress, "tun address")
		server  = flag.String("server-ip", "", "resolved server address (optional)")
		logPath = flag.String("engine-log", "/var/lib/lgvpn/logs/engine.log", "engine log path")
	)
	flag.Parse()

	var raw []byte
	var err error
	if *uriFile != "" {
		raw, err = os.ReadFile(*uriFile)
	} else {
		raw, err = io.ReadAll(io.LimitReader(os.Stdin, 8192))
	}
	if err != nil {
		fatal("чтение URI: %v", err)
	}

	res, err := importer.ParseURI(strings.TrimSpace(string(raw)))
	if err != nil {
		fatal("разбор URI: %v", err)
	}
	settings := model.DefaultSettings()
	cfg, err := sb.Build(sb.BuildOptions{
		Node:     res.Node,
		Settings: settings,
		ServerIP: *server,
		TunName:  *tun,
		TunAddr:  *addr,
		LogPath:  *logPath,
	})
	if err != nil {
		fatal("сборка конфигурации: %v", err)
	}
	b, err := cfg.Marshal()
	if err != nil {
		fatal("сериализация: %v", err)
	}
	if *out == "" {
		os.Stdout.Write(b)
		return
	}
	if err := sb.WriteFileAtomic(*out, b, 0o600); err != nil {
		fatal("запись: %v", err)
	}
	fmt.Fprintf(os.Stderr, "конфигурация записана: %s (сервер %s)\n", *out, res.Node.Endpoint())
}

func fatal(format string, args ...any) {
	fmt.Fprintf(os.Stderr, format+"\n", args...)
	os.Exit(2)
}
