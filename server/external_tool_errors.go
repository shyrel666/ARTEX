package server

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
)

// External tool failures can contain a full URL, command or remote response
// body. Only publish error categories to activity records, API clients and logs.
func externalToolError(stage string, err error) error {
	var dns *net.DNSError
	var cert *tls.CertificateVerificationError
	var ne net.Error
	switch {
	case errors.Is(err, context.Canceled):
		return fmt.Errorf("%s: %w", stage, context.Canceled)
	case errors.Is(err, context.DeadlineExceeded):
		return fmt.Errorf("%s: %w", stage, context.DeadlineExceeded)
	case errors.As(err, &ne) && ne.Timeout():
		return fmt.Errorf("%s: 连接超时", stage)
	case errors.As(err, &dns):
		return fmt.Errorf("%s: 域名解析失败", stage)
	case errors.As(err, &cert):
		return fmt.Errorf("%s: TLS 证书校验失败", stage)
	case errors.Is(err, io.ErrUnexpectedEOF):
		return fmt.Errorf("%s: 响应不完整", stage)
	default:
		return errors.New(stage)
	}
}
