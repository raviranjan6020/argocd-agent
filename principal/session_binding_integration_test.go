// Copyright 2026 The argocd-agent Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package principal

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"os"
	"path"
	"regexp"
	"testing"
	"time"

	"github.com/argoproj-labs/argocd-agent/internal/auth"
	"github.com/argoproj-labs/argocd-agent/internal/auth/mtls"
	"github.com/argoproj-labs/argocd-agent/internal/tlsutil"
	"github.com/argoproj-labs/argocd-agent/pkg/api/grpc/authapi"
	"github.com/argoproj-labs/argocd-agent/pkg/api/grpc/eventstreamapi"
	"github.com/argoproj-labs/argocd-agent/pkg/types"
	"github.com/argoproj-labs/argocd-agent/test/fake/kube"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
)

// Test_Serve_MTLSSessionBinding reproduces issue #1260 over a real TLS
// listener: agent A's tokens must not work on a connection opened with agent
// B's client certificate, while each agent keeps working on its own connection.
func Test_Serve_MTLSSessionBinding(t *testing.T) {
	dir := t.TempDir()
	opts := tlsutil.KeyGenOptions{}

	caPEM, caKeyPEM, err := tlsutil.GenerateCaCertificate("test-ca", 1, opts)
	require.NoError(t, err)
	caBlock, _ := pem.Decode([]byte(caPEM))
	require.NotNil(t, caBlock)
	caCert, err := x509.ParseCertificate(caBlock.Bytes)
	require.NoError(t, err)
	caKey, err := tlsutil.ParsePrivateKeyFromPEM([]byte(caKeyPEM))
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(path.Join(dir, "ca.crt"), []byte(caPEM), 0o600))

	srvPEM, srvKeyPEM, err := tlsutil.GenerateServerCertificate("principal", caCert, caKey, []string{"127.0.0.1"}, nil, 1, opts)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(path.Join(dir, "tls.crt"), []byte(srvPEM), 0o600))
	require.NoError(t, os.WriteFile(path.Join(dir, "tls.key"), []byte(srvKeyPEM), 0o600))

	agentCert := func(name string) tls.Certificate {
		certPEM, keyPEM, err := tlsutil.GenerateClientCertificate(name, caCert, caKey, 1, opts)
		require.NoError(t, err)
		c, err := tls.X509KeyPair([]byte(certPEM), []byte(keyPEM))
		require.NoError(t, err)
		return c
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	// Same --auth value as hack/dev-env/start-principal.sh, and
	// --client-cert-subject-match left at its default (false).
	methods := auth.NewMethods()
	require.NoError(t, methods.RegisterMethod(auth.MethodMTLS, mtls.NewMTLSAuthentication(regexp.MustCompile(`CN=([^,]+)`), mtls.IdentitySourceSubject)))

	s, err := NewServer(ctx, kube.NewKubernetesFakeClientWithApps(testNamespace), testNamespace,
		WithTLSKeyPairFromPath(path.Join(dir, "tls.crt"), path.Join(dir, "tls.key")),
		WithTLSRootCaFromFile(path.Join(dir, "ca.crt")),
		WithRequireClientCerts(true),
		WithAuthMethods(methods),
		WithGeneratedTokenSigningKey(),
		WithListenerPort(0),
		WithListenerAddress("127.0.0.1"),
		WithShutDownGracePeriod(2*time.Second),
		WithGRPC(true),
		WithRedisProxyDisabled(),
		WithInformerSyncTimeout(5*time.Second),
	)
	require.NoError(t, err)
	require.NoError(t, s.Start(ctx, make(chan error)))
	defer func() { assert.NoError(t, s.Shutdown()) }()

	roots := x509.NewCertPool()
	require.True(t, roots.AppendCertsFromPEM([]byte(caPEM)))
	dial := func(cert tls.Certificate) *grpc.ClientConn {
		conn, err := grpc.NewClient(fmt.Sprintf("%s:%d", s.listener.host, s.listener.port),
			grpc.WithTransportCredentials(credentials.NewTLS(&tls.Config{
				RootCAs:      roots,
				Certificates: []tls.Certificate{cert},
				MinVersion:   tls.VersionTLS12,
			})))
		require.NoError(t, err)
		t.Cleanup(func() { _ = conn.Close() })
		return conn
	}
	connA := dial(agentCert("agent-a"))
	connB := dial(agentCert("agent-b"))

	login := func(conn *grpc.ClientConn) *authapi.AuthResponse {
		r, err := authapi.NewAuthenticationClient(conn).Authenticate(ctx, &authapi.AuthRequest{
			Method:  auth.MethodMTLS,
			Mode:    types.AgentModeManaged.String(),
			Version: s.version.Version(),
		})
		require.NoError(t, err)
		return r
	}
	push := func(conn *grpc.ClientConn, token string) error {
		stream, err := eventstreamapi.NewEventStreamClient(conn).Push(metadata.AppendToOutgoingContext(ctx, "authorization", token))
		if err != nil {
			return err
		}
		_, err = stream.CloseAndRecv()
		return err
	}

	sessionA := login(connA)
	sessionB := login(connB)

	t.Run("each agent's token works on its own connection", func(t *testing.T) {
		assert.NoError(t, push(connA, sessionA.AccessToken))
		assert.NoError(t, push(connB, sessionB.AccessToken))
	})

	t.Run("agent A's access token is rejected on agent B's connection", func(t *testing.T) {
		assert.Equal(t, codes.Unauthenticated, status.Code(push(connB, sessionA.AccessToken)))
	})

	t.Run("agent A's refresh token is rejected on agent B's connection", func(t *testing.T) {
		_, err := authapi.NewAuthenticationClient(connB).RefreshToken(ctx, &authapi.RefreshTokenRequest{RefreshToken: sessionA.RefreshToken})
		assert.Equal(t, codes.Unauthenticated, status.Code(err))
	})

	t.Run("agent A can refresh on its own connection and use the new token", func(t *testing.T) {
		r, err := authapi.NewAuthenticationClient(connA).RefreshToken(ctx, &authapi.RefreshTokenRequest{RefreshToken: sessionA.RefreshToken})
		require.NoError(t, err)
		require.NotEmpty(t, r.AccessToken)
		assert.NoError(t, push(connA, r.AccessToken))
		assert.Equal(t, codes.Unauthenticated, status.Code(push(connB, r.AccessToken)))
	})
}
