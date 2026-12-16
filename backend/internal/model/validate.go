package model

import (
	"errors"
	"fmt"
	"regexp"
	"strings"
)

var reUUID = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

// Validate performs offline semantic checks on a parsed node.
func (n *Node) Validate() error {
	if n.Host == "" {
		return errors.New("пустой адрес сервера")
	}
	if n.Port < 1 || n.Port > 65535 {
		return errors.New("порт вне диапазона")
	}
	if !reUUID.MatchString(strings.ToLower(n.UUID)) {
		return errors.New("некорректный UUID")
	}
	switch n.Network {
	case "tcp", "ws", "grpc", "http", "h2":
	default:
		return fmt.Errorf("неподдерживаемый транспорт %q", n.Network)
	}
	switch n.Security {
	case "reality":
		if n.PublicKey == "" {
			return errors.New("reality без public key (pbk)")
		}
		if n.SNI == "" {
			n.SNI = n.Host
		}
	case "tls", "none", "":
	default:
		return fmt.Errorf("неподдерживаемый тип безопасности %q", n.Security)
	}
	if n.Encryption != "" && n.Encryption != "none" {
		return fmt.Errorf("неподдерживаемое шифрование %q", n.Encryption)
	}
	return nil
}
