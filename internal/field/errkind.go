// Package field is the measuring part of ctrlz-field (p4b-proxy 15.8): the tool the
// owner runs on a laptop on each operator line. It talks to a test Endpoint and
// writes one JSON report that never holds an address, name or path it was given.
package field

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"strings"
	"syscall"

	"github.com/quic-go/quic-go"
)

// Outcome kinds. A report holds one of these where an error was, and never the text of
// the error: a Go network error carries the address it dialled ("dial tcp 1.2.3.4:443"),
// which would put an Endpoint address into a file the owner sends to us.
const (
	KindOK          = "ok"
	KindTimeout     = "timeout"
	KindReset       = "reset"
	KindRefused     = "refused"
	KindEOF         = "eof"
	KindTLSAlert    = "tls_alert"
	KindCert        = "cert"
	KindUnreachable = "unreachable"
	KindQUIC        = "quic_error"
	KindHTTP        = "http_error"
	KindBadReply    = "bad_reply"
	KindOther       = "other"
)

// classify maps an error to one of the kinds above. The text matches are for Windows
// and macOS, whose socket errors do not compare equal to the syscall constants.
func classify(err error) string {
	if err == nil {
		return KindOK
	}
	var (
		idle   *quic.IdleTimeoutError
		hand   *quic.HandshakeTimeoutError
		tr     *quic.TransportError
		app    *quic.ApplicationError
		reset  *quic.StatelessResetError
		verErr *tls.CertificateVerificationError
		unk    x509.UnknownAuthorityError
		hostE  x509.HostnameError
		certI  x509.CertificateInvalidError
		alert  tls.AlertError
		ne     net.Error
	)
	switch {
	case errors.Is(err, errBadReply):
		return KindBadReply
	case errors.Is(err, errHTTP):
		return KindHTTP
	case errors.Is(err, context.DeadlineExceeded), errors.As(err, &idle), errors.As(err, &hand):
		return KindTimeout
	case errors.As(err, &verErr), errors.As(err, &unk), errors.As(err, &hostE), errors.As(err, &certI):
		return KindCert
	case errors.As(err, &reset):
		return KindReset
	case errors.As(err, &app):
		return KindQUIC
	case errors.As(err, &tr):
		return KindQUIC
	case errors.Is(err, syscall.ECONNRESET):
		return KindReset
	case errors.Is(err, syscall.ECONNREFUSED):
		return KindRefused
	case errors.As(err, &alert):
		return KindTLSAlert
	}
	s := strings.ToLower(err.Error())
	switch {
	case strings.Contains(s, "connection reset"), strings.Contains(s, "forcibly closed"):
		return KindReset
	case strings.Contains(s, "refused"):
		return KindRefused
	case strings.Contains(s, "remote error: tls"):
		return KindTLSAlert
	case strings.Contains(s, "certificate"), strings.Contains(s, "x509"):
		return KindCert
	case strings.Contains(s, "unreachable"), strings.Contains(s, "no route"):
		return KindUnreachable
	case errors.Is(err, io.EOF), errors.Is(err, io.ErrUnexpectedEOF), strings.Contains(s, "eof"):
		return KindEOF
	case errors.As(err, &ne) && ne.Timeout():
		return KindTimeout
	case strings.Contains(s, "timeout"), strings.Contains(s, "deadline"):
		return KindTimeout
	}
	return KindOther
}
