package mailer

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"net/textproto"
	"strings"
	"time"

	"github.com/oarkflow/authx/authx"
)

type SMTPConfig struct {
	Address            string
	Host               string
	Username           string
	Password           string
	From               string
	FromName           string
	ImplicitTLS        bool
	RequireSTARTTLS    bool
	InsecureSkipVerify bool
	Timeout            time.Duration
}

type SMTP struct{ cfg SMTPConfig }

func NewSMTP(cfg SMTPConfig) (*SMTP, error) {
	if cfg.Address == "" || cfg.Host == "" || cfg.From == "" {
		return nil, authx.ErrInvalidInput
	}
	if strings.ContainsAny(cfg.From, "\r\n") || strings.ContainsAny(cfg.FromName, "\r\n") {
		return nil, authx.ErrInvalidInput
	}
	if cfg.Timeout <= 0 {
		cfg.Timeout = 10 * time.Second
	}
	return &SMTP{cfg: cfg}, nil
}

func (s *SMTP) Send(ctx context.Context, message authx.EmailMessage) error {
	if strings.ContainsAny(message.To+message.Subject, "\r\n") || message.To == "" {
		return authx.ErrInvalidInput
	}
	dialer := net.Dialer{Timeout: s.cfg.Timeout}
	var conn net.Conn
	var err error
	tlsCfg := &tls.Config{ServerName: s.cfg.Host, MinVersion: tls.VersionTLS12, InsecureSkipVerify: s.cfg.InsecureSkipVerify}
	if s.cfg.ImplicitTLS {
		conn, err = tls.DialWithDialer(&dialer, "tcp", s.cfg.Address, tlsCfg)
	} else {
		conn, err = dialer.DialContext(ctx, "tcp", s.cfg.Address)
	}
	if err != nil {
		return err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(s.cfg.Timeout))
	client := textproto.NewConn(conn)
	defer client.Close()
	if _, _, err := client.ReadResponse(220); err != nil {
		return err
	}
	if err := smtpCommand(client, 250, "EHLO "+localHostname()); err != nil {
		return err
	}
	if !s.cfg.ImplicitTLS {
		if err := smtpCommand(client, 220, "STARTTLS"); err != nil {
			if s.cfg.RequireSTARTTLS {
				return err
			}
		} else {
			tlsConn := tls.Client(conn, tlsCfg)
			if err := tlsConn.HandshakeContext(ctx); err != nil {
				return err
			}
			conn = tlsConn
			client = textproto.NewConn(conn)
			if err := smtpCommand(client, 250, "EHLO "+localHostname()); err != nil {
				return err
			}
		}
	}
	if s.cfg.Username != "" {
		payload := base64.StdEncoding.EncodeToString([]byte("\x00" + s.cfg.Username + "\x00" + s.cfg.Password))
		if err := smtpCommand(client, 235, "AUTH PLAIN "+payload); err != nil {
			return err
		}
	}
	if err := smtpCommand(client, 250, "MAIL FROM:<"+s.cfg.From+">"); err != nil {
		return err
	}
	if err := smtpCommand(client, 250, "RCPT TO:<"+message.To+">"); err != nil {
		return err
	}
	if err := smtpCommand(client, 354, "DATA"); err != nil {
		return err
	}
	writer := bufio.NewWriter(conn)
	body := buildMIME(s.cfg, message)
	for _, line := range strings.Split(body, "\n") {
		line = strings.TrimSuffix(line, "\r")
		if strings.HasPrefix(line, ".") {
			line = "." + line
		}
		if _, err := io.WriteString(writer, line+"\r\n"); err != nil {
			return err
		}
	}
	if _, err := io.WriteString(writer, ".\r\n"); err != nil {
		return err
	}
	if err := writer.Flush(); err != nil {
		return err
	}
	if _, _, err := client.ReadResponse(250); err != nil {
		return err
	}
	_ = smtpCommand(client, 221, "QUIT")
	return nil
}

func smtpCommand(c *textproto.Conn, expect int, command string) error {
	id, err := c.Cmd("%s", command)
	if err != nil {
		return err
	}
	c.StartResponse(id)
	_, _, err = c.ReadResponse(expect)
	c.EndResponse(id)
	return err
}

func buildMIME(cfg SMTPConfig, m authx.EmailMessage) string {
	from := cfg.From
	if cfg.FromName != "" {
		from = fmt.Sprintf("%s <%s>", encodeHeader(cfg.FromName), cfg.From)
	}
	var b strings.Builder
	b.WriteString("From: " + from + "\r\n")
	b.WriteString("To: " + m.To + "\r\n")
	b.WriteString("Subject: " + encodeHeader(m.Subject) + "\r\n")
	b.WriteString("MIME-Version: 1.0\r\n")
	for k, v := range m.Headers {
		if strings.ContainsAny(k+v, "\r\n") || k == "" {
			continue
		}
		b.WriteString(k + ": " + v + "\r\n")
	}
	if m.HTML == "" {
		b.WriteString("Content-Type: text/plain; charset=UTF-8\r\n")
		b.WriteString("Content-Transfer-Encoding: 8bit\r\n\r\n")
		b.WriteString(m.Text)
		return b.String()
	}
	boundary := "authx-" + base64.RawURLEncoding.EncodeToString([]byte(time.Now().UTC().Format(time.RFC3339Nano)))
	b.WriteString("Content-Type: multipart/alternative; boundary=" + boundary + "\r\n\r\n")
	b.WriteString("--" + boundary + "\r\nContent-Type: text/plain; charset=UTF-8\r\nContent-Transfer-Encoding: 8bit\r\n\r\n" + m.Text + "\r\n")
	b.WriteString("--" + boundary + "\r\nContent-Type: text/html; charset=UTF-8\r\nContent-Transfer-Encoding: 8bit\r\n\r\n" + m.HTML + "\r\n")
	b.WriteString("--" + boundary + "--\r\n")
	return b.String()
}

func encodeHeader(v string) string {
	for _, r := range v {
		if r > 127 {
			return "=?UTF-8?B?" + base64.StdEncoding.EncodeToString([]byte(v)) + "?="
		}
	}
	return v
}

func localHostname() string { return "localhost" }

// LogSender is a development-only sender that never prints codes in production
// unless the caller deliberately wires this implementation.
type LogSender struct{ Writer io.Writer }

func (s LogSender) Send(_ context.Context, m authx.EmailMessage) error {
	if s.Writer == nil {
		return errors.New("mailer: nil writer")
	}
	_, err := fmt.Fprintf(s.Writer, "MAIL to=%s subject=%q\n%s\n", m.To, m.Subject, m.Text)
	return err
}
