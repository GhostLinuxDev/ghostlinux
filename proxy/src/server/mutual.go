package server

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net/http"
)

// SetupMutual returns the HTTPS server of an app node. It serves the node's
// own certificate, which certificate returns for each connection so that a
// renewed one takes effect at once. It accepts only clients holding a
// certificate signed by the ingress CA, given in PEM, so nothing but ingress reaches the app.
func SetupMutual(certificate func(*tls.ClientHelloInfo) (*tls.Certificate, error), ingressCA []byte, handler http.Handler) (*http.Server, error) {
	ingress := x509.NewCertPool()
	if !ingress.AppendCertsFromPEM(ingressCA) {
		return nil, errors.New("invalid ingress CA")
	}
	return limit(&http.Server{
		Handler: handler,
		TLSConfig: &tls.Config{
			MinVersion:     tls.VersionTLS13,
			GetCertificate: certificate,
			ClientAuth:     tls.RequireAndVerifyClientCert,
			ClientCAs:      ingress,
		},
	}), nil
}
