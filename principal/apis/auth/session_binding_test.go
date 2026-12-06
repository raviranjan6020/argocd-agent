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

package auth

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"net/url"
	"regexp"
	"testing"
	"time"

	"github.com/argoproj-labs/argocd-agent/internal/auth"
	"github.com/argoproj-labs/argocd-agent/internal/auth/mtls"
	issuermock "github.com/argoproj-labs/argocd-agent/internal/issuer/mocks"
	"github.com/argoproj-labs/argocd-agent/internal/queue"
	"github.com/argoproj-labs/argocd-agent/internal/version"
	"github.com/argoproj-labs/argocd-agent/pkg/api/grpc/authapi"
	"github.com/golang-jwt/jwt/v5"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/peer"
)

// spiffeMethods returns auth methods with mTLS identity taken from a SPIFFE
// URI SAN, the case that the CN-only --client-cert-subject-match rejects.
func spiffeMethods(t *testing.T) *auth.Methods {
	t.Helper()
	ms := auth.NewMethods()
	m := mtls.NewMTLSAuthentication(regexp.MustCompile(`^spiffe://example\.org/agent/([a-z0-9-]+)$`), mtls.IdentitySourceURI)
	require.NoError(t, ms.RegisterMethod(auth.MethodMTLS, m))
	return ms
}

// peerWithAgentCert returns a context whose TLS peer presents a verified
// certificate for the given agent as a SPIFFE URI SAN.
func peerWithAgentCert(t *testing.T, agent string) context.Context {
	t.Helper()
	u, err := url.Parse("spiffe://example.org/agent/" + agent)
	require.NoError(t, err)
	cert := &x509.Certificate{URIs: []*url.URL{u}}
	p := &peer.Peer{AuthInfo: credentials.TLSInfo{State: tls.ConnectionState{VerifiedChains: [][]*x509.Certificate{{cert}}}}}
	return peer.NewContext(context.Background(), p)
}

func Test_Authenticate_MTLSBindsSession(t *testing.T) {
	encoded := `{"clientID":"agent-a","mode":"managed","method":"mtls"}`
	iss := issuermock.NewIssuer(t)
	iss.On("IssueAccessToken", encoded, mock.Anything).Return("access", nil)
	iss.On("IssueRefreshToken", encoded, mock.Anything).Return("refresh", nil)

	auths, err := NewServer(queue.NewSendRecvQueues(), "argocd", spiffeMethods(t), iss)
	require.NoError(t, err)
	r, err := auths.Authenticate(peerWithAgentCert(t, "agent-a"), &authapi.AuthRequest{
		Method:  auth.MethodMTLS,
		Mode:    "managed",
		Version: version.New("argocd-agent").Version(),
	})
	require.NoError(t, err)
	assert.Equal(t, "access", r.AccessToken)
	assert.Equal(t, "refresh", r.RefreshToken)
}

func Test_RefreshToken_MTLSSession(t *testing.T) {
	encoded := `{"clientID":"agent-a","mode":"managed","method":"mtls"}`
	refreshIssuer := func(t *testing.T) *issuermock.Issuer {
		claims := issuermock.NewClaims(t)
		claims.On("GetSubject").Return(encoded, nil)
		claims.On("GetExpirationTime").Return(jwt.NewNumericDate(time.Now().Add(time.Hour)), nil).Maybe()
		iss := issuermock.NewIssuer(t)
		iss.On("ValidateRefreshToken", "refresh").Return(claims, nil)
		return iss
	}

	t.Run("same agent's certificate gets a new access token", func(t *testing.T) {
		iss := refreshIssuer(t)
		iss.On("IssueAccessToken", encoded, mock.Anything).Return("access", nil)
		auths, err := NewServer(queue.NewSendRecvQueues(), "argocd", spiffeMethods(t), iss)
		require.NoError(t, err)
		r, err := auths.RefreshToken(peerWithAgentCert(t, "agent-a"), &authapi.RefreshTokenRequest{RefreshToken: "refresh"})
		require.NoError(t, err)
		assert.Equal(t, "access", r.AccessToken)
	})

	t.Run("another agent's certificate is rejected", func(t *testing.T) {
		// No IssueAccessToken expectation: the mock fails the test if a token is issued.
		auths, err := NewServer(queue.NewSendRecvQueues(), "argocd", spiffeMethods(t), refreshIssuer(t))
		require.NoError(t, err)
		r, err := auths.RefreshToken(peerWithAgentCert(t, "agent-b"), &authapi.RefreshTokenRequest{RefreshToken: "refresh"})
		assert.ErrorIs(t, err, errAuthenticationFailed)
		assert.Nil(t, r)
	})

	t.Run("no client certificate is rejected", func(t *testing.T) {
		auths, err := NewServer(queue.NewSendRecvQueues(), "argocd", spiffeMethods(t), refreshIssuer(t))
		require.NoError(t, err)
		r, err := auths.RefreshToken(context.Background(), &authapi.RefreshTokenRequest{RefreshToken: "refresh"})
		assert.ErrorIs(t, err, errAuthenticationFailed)
		assert.Nil(t, r)
	})
}
