// Copyright 2024 The argocd-agent Authors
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
	"fmt"
	"net/url"
	"regexp"
	"testing"
	"time"

	"github.com/argoproj-labs/argocd-agent/internal/auth"
	authmock "github.com/argoproj-labs/argocd-agent/internal/auth/mocks"
	"github.com/argoproj-labs/argocd-agent/internal/auth/mtls"
	"github.com/argoproj-labs/argocd-agent/internal/auth/userpass"
	issuermock "github.com/argoproj-labs/argocd-agent/internal/issuer/mocks"
	"github.com/argoproj-labs/argocd-agent/internal/queue"
	"github.com/argoproj-labs/argocd-agent/internal/version"
	"github.com/argoproj-labs/argocd-agent/pkg/api/grpc/authapi"
	"github.com/argoproj-labs/argocd-agent/principal/registration"
	"github.com/argoproj-labs/argocd-agent/test/fake/kube"
	"github.com/golang-jwt/jwt/v5"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/peer"
)

func Test_Authenticate(t *testing.T) {
	encodedSubject := `{"clientID":"user1","mode":"managed"}`
	queues := queue.NewSendRecvQueues()
	testVersion := version.New("argocd-agent").Version()

	t.Run("Authentication method unsupported", func(t *testing.T) {
		auths, err := NewServer(queues, "argocd", nil, nil)
		require.NoError(t, err)
		_, err = auths.Authenticate(context.TODO(), &authapi.AuthRequest{
			Method:      auth.MethodUserPass,
			Credentials: map[string]string{userpass.ClientIDField: "user1", userpass.ClientSecretField: "password"},
			Mode:        "managed",
			Version:     testVersion,
		})
		assert.ErrorContains(t, err, authFailedMessage)
	})

	t.Run("Missing version", func(t *testing.T) {
		ams := auth.NewMethods()
		am := authmock.NewMethod(t)
		// Mock authentication to succeed so we reach version validation
		am.On("Authenticate", mock.Anything, mock.Anything).Return("user1", nil)
		ams.RegisterMethod(auth.MethodUserPass, am)

		auths, err := NewServer(queues, "argocd", ams, nil)
		require.NoError(t, err)
		_, err = auths.Authenticate(context.TODO(), &authapi.AuthRequest{
			Method:      auth.MethodUserPass,
			Credentials: map[string]string{userpass.ClientIDField: "user1", userpass.ClientSecretField: "password"},
			Mode:        "managed",
			Version:     "",
		})
		assert.ErrorContains(t, err, "agent version is required")
	})

	t.Run("Version mismatch", func(t *testing.T) {
		ams := auth.NewMethods()
		am := authmock.NewMethod(t)
		// Mock authentication to succeed so we reach version validation
		am.On("Authenticate", mock.Anything, mock.Anything).Return("user1", nil)
		ams.RegisterMethod(auth.MethodUserPass, am)

		auths, err := NewServer(queues, "argocd", ams, nil)
		require.NoError(t, err)
		_, err = auths.Authenticate(context.TODO(), &authapi.AuthRequest{
			Method:      auth.MethodUserPass,
			Credentials: map[string]string{userpass.ClientIDField: "user1", userpass.ClientSecretField: "password"},
			Mode:        "managed",
			Version:     testVersion + "-mismatch",
		})
		assert.ErrorContains(t, err, "version mismatch")
	})

	t.Run("Authentication successful", func(t *testing.T) {
		ams := auth.NewMethods()
		am := authmock.NewMethod(t)
		am.On("Authenticate", mock.Anything, mock.Anything).Return("user1", nil)
		ams.RegisterMethod(auth.MethodUserPass, am)

		iss := issuermock.NewIssuer(t)
		iss.On("IssueAccessToken", encodedSubject, mock.Anything).Return("access", nil)
		iss.On("IssueRefreshToken", encodedSubject, mock.Anything).Return("refresh", nil)

		auths, err := NewServer(queues, "argocd", ams, iss)
		require.NoError(t, err)
		r, err := auths.Authenticate(context.TODO(), &authapi.AuthRequest{
			Method:         auth.MethodUserPass,
			Credentials:    map[string]string{userpass.ClientIDField: "user1", userpass.ClientSecretField: "password"},
			Mode:           "managed",
			Version:        testVersion,
			AgentNamespace: "argocd-agent",
		})
		require.NoError(t, err)
		require.NotNil(t, r)
		assert.Equal(t, "access", r.AccessToken)
		assert.Equal(t, "refresh", r.RefreshToken)
		assert.Equal(t, testVersion, r.Version)
		assert.Equal(t, "argocd", r.PrincipalNamespace)
	})

	t.Run("Wrong credentials", func(t *testing.T) {
		ams := auth.NewMethods()
		am := authmock.NewMethod(t)
		am.On("Authenticate", mock.Anything, mock.Anything).Return("", errAuthenticationFailed)
		ams.RegisterMethod(auth.MethodUserPass, am)
		auths, err := NewServer(queues, "argocd", ams, nil)
		require.NoError(t, err)
		_, err = auths.Authenticate(context.TODO(), &authapi.AuthRequest{
			Method:      auth.MethodUserPass,
			Credentials: map[string]string{userpass.ClientIDField: "user1", userpass.ClientSecretField: "wordpass"},
			Mode:        "managed",
			Version:     testVersion,
		})
		require.ErrorContains(t, err, "authentication failed")
	})

	t.Run("Error issuing an access token", func(t *testing.T) {
		ams := auth.NewMethods()
		am := authmock.NewMethod(t)
		am.On("Authenticate", mock.Anything, mock.Anything).Return("user1", nil)
		ams.RegisterMethod(auth.MethodUserPass, am)
		iss := issuermock.NewIssuer(t)
		iss.On("IssueAccessToken", encodedSubject, mock.Anything).Return("", fmt.Errorf("oops"))
		auths, err := NewServer(queues, "argocd", ams, iss)
		require.NoError(t, err)
		_, err = auths.Authenticate(context.TODO(), &authapi.AuthRequest{
			Method:      auth.MethodUserPass,
			Credentials: map[string]string{userpass.ClientIDField: "user1", userpass.ClientSecretField: "wordpass"},
			Mode:        "managed",
			Version:     testVersion,
		})
		require.ErrorContains(t, err, "authentication failed")
	})

	t.Run("Error issuing an refresh token", func(t *testing.T) {
		ams := auth.NewMethods()
		am := authmock.NewMethod(t)
		am.On("Authenticate", mock.Anything, mock.Anything).Return("user1", nil)
		ams.RegisterMethod(auth.MethodUserPass, am)
		iss := issuermock.NewIssuer(t)
		iss.On("IssueAccessToken", encodedSubject, mock.Anything).Return("access", nil)
		iss.On("IssueRefreshToken", encodedSubject, mock.Anything).Return("", fmt.Errorf("oops"))
		auths, err := NewServer(queues, "argocd", ams, iss)
		require.NoError(t, err)
		_, err = auths.Authenticate(context.TODO(), &authapi.AuthRequest{
			Method:      auth.MethodUserPass,
			Credentials: map[string]string{userpass.ClientIDField: "user1", userpass.ClientSecretField: "wordpass"},
			Mode:        "managed",
			Version:     testVersion,
		})
		require.ErrorContains(t, err, "authentication failed")
	})

	t.Run("Continue authentication even when self cluster registration is disabled", func(t *testing.T) {
		ams := auth.NewMethods()
		am := authmock.NewMethod(t)
		am.On("Authenticate", mock.Anything, mock.Anything).Return("user1", nil)
		ams.RegisterMethod(auth.MethodUserPass, am)

		iss := issuermock.NewIssuer(t)
		iss.On("IssueAccessToken", encodedSubject, mock.Anything).Return("access", nil)
		iss.On("IssueRefreshToken", encodedSubject, mock.Anything).Return("refresh", nil)

		// Create manager with agent registration disabled
		kubeclient := kube.NewFakeKubeClient("argocd")
		mgr := registration.NewAgentRegistrationManager(false, "argocd", "resource-proxy:8443", "", kubeclient, iss, nil)

		auths, err := NewServer(queues, "argocd", ams, iss, WithAgentRegistrationManager(mgr))
		require.NoError(t, err)
		r, err := auths.Authenticate(context.TODO(), &authapi.AuthRequest{
			Method:      auth.MethodUserPass,
			Credentials: map[string]string{userpass.ClientIDField: "user1", userpass.ClientSecretField: "password"},
			Mode:        "managed",
			Version:     testVersion,
		})
		require.NoError(t, err)
		require.NotNil(t, r)
		assert.Equal(t, "access", r.AccessToken)
		assert.Equal(t, "refresh", r.RefreshToken)
	})

	t.Run("Authentication fails when agent registration fails", func(t *testing.T) {
		ams := auth.NewMethods()
		am := authmock.NewMethod(t)
		am.On("Authenticate", mock.Anything, mock.Anything).Return("user1", nil)
		ams.RegisterMethod(auth.MethodUserPass, am)

		// Create manager with agent registration enabled but no CA cert path to make it fail
		kubeclient := kube.NewFakeClientsetWithResources()
		mockIss := issuermock.NewIssuer(t)
		mockIss.On("IssueResourceProxyToken", "user1").Return("test-token", nil)
		mgr := registration.NewAgentRegistrationManager(true, "argocd", "resource-proxy:8443", "", kubeclient, mockIss, nil)

		auths, err := NewServer(queues, "argocd", ams, nil, WithAgentRegistrationManager(mgr))
		require.NoError(t, err)

		_, err = auths.Authenticate(context.TODO(), &authapi.AuthRequest{
			Method:      auth.MethodUserPass,
			Credentials: map[string]string{userpass.ClientIDField: "user1", userpass.ClientSecretField: "password"},
			Mode:        "managed",
			Version:     testVersion,
		})
		require.ErrorContains(t, err, "authentication failed")
	})

	t.Run("Authentication successful with nil cluster registration manager", func(t *testing.T) {
		ams := auth.NewMethods()
		am := authmock.NewMethod(t)
		am.On("Authenticate", mock.Anything, mock.Anything).Return("user1", nil)
		ams.RegisterMethod(auth.MethodUserPass, am)

		iss := issuermock.NewIssuer(t)
		iss.On("IssueAccessToken", encodedSubject, mock.Anything).Return("access", nil)
		iss.On("IssueRefreshToken", encodedSubject, mock.Anything).Return("refresh", nil)

		// No cluster registration manager provided
		auths, err := NewServer(queues, "argocd", ams, iss)
		require.NoError(t, err)
		r, err := auths.Authenticate(context.TODO(), &authapi.AuthRequest{
			Method:      auth.MethodUserPass,
			Credentials: map[string]string{userpass.ClientIDField: "user1", userpass.ClientSecretField: "password"},
			Mode:        "managed",
			Version:     testVersion,
		})
		require.NoError(t, err)
		require.NotNil(t, r)
		assert.Equal(t, "access", r.AccessToken)
		assert.Equal(t, "refresh", r.RefreshToken)
	})

	t.Run("mtls session records the method in the token subject", func(t *testing.T) {
		mtlsSubject := `{"clientID":"agent-a","mode":"managed","method":"mtls"}`
		iss := issuermock.NewIssuer(t)
		iss.On("IssueAccessToken", mtlsSubject, mock.Anything).Return("access", nil)
		iss.On("IssueRefreshToken", mtlsSubject, mock.Anything).Return("refresh", nil)
		auths, err := NewServer(queues, "argocd", spiffeMethods(t), iss)
		require.NoError(t, err)
		_, err = auths.Authenticate(peerWithAgentCert(t, "agent-a"), &authapi.AuthRequest{
			Method:  auth.MethodMTLS,
			Mode:    "managed",
			Version: testVersion,
		})
		require.NoError(t, err)
	})
}

func Test_RefreshToken(t *testing.T) {
	encodedSubject := `{"clientID":"user1","mode":"managed"}`
	queues := queue.NewSendRecvQueues()
	t.Run("Get a new access token from refresh token", func(t *testing.T) {
		methods := auth.NewMethods()

		claims := issuermock.NewClaims(t)
		claims.On("GetSubject").Return(encodedSubject, nil)
		claims.On("GetExpirationTime").Return(jwt.NewNumericDate(time.Now().Add(1*time.Hour)), nil)
		issuer := issuermock.NewIssuer(t)
		issuer.On("ValidateRefreshToken", "refresh").Return(claims, nil)
		issuer.On("IssueAccessToken", encodedSubject, mock.Anything).Return("access", nil)
		// issuer.On("IssueRefreshToken", "user1", mock.Anything).Return("refresh", nil)

		auths, err := NewServer(queues, "argocd", methods, issuer)
		require.NoError(t, err)
		nr, err := auths.RefreshToken(context.TODO(), &authapi.RefreshTokenRequest{RefreshToken: "refresh"})
		require.NoError(t, err)
		require.NotNil(t, nr)
		assert.Equal(t, "access", nr.AccessToken)
		assert.Equal(t, "", nr.RefreshToken)
	})

	t.Run("Get a new access token and refresh token from refresh token", func(t *testing.T) {
		methods := auth.NewMethods()
		claims := issuermock.NewClaims(t)
		claims.On("GetSubject").Return(encodedSubject, nil)
		claims.On("GetExpirationTime").Return(jwt.NewNumericDate(time.Now().Add(refreshTokenAutoRefresh-1*time.Minute)), nil)
		issuer := issuermock.NewIssuer(t)
		issuer.On("ValidateRefreshToken", "refresh").Return(claims, nil)
		issuer.On("IssueAccessToken", encodedSubject, mock.Anything).Return("access", nil)
		issuer.On("IssueRefreshToken", encodedSubject, mock.Anything).Return("refresh", nil)

		auths, err := NewServer(queues, "argocd", methods, issuer)
		require.NoError(t, err)
		nr, err := auths.RefreshToken(context.TODO(), &authapi.RefreshTokenRequest{RefreshToken: "refresh"})
		require.NoError(t, err)
		require.NotNil(t, nr)
		assert.Equal(t, "access", nr.AccessToken)
		assert.Equal(t, "refresh", nr.RefreshToken)
	})

	t.Run("mtls session is only refreshed on the same agent's connection", func(t *testing.T) {
		mtlsSubject := `{"clientID":"agent-a","mode":"managed","method":"mtls"}`
		for _, tc := range []struct {
			name string
			ctx  context.Context
			ok   bool
		}{
			{"same agent", peerWithAgentCert(t, "agent-a"), true},
			{"another agent", peerWithAgentCert(t, "agent-b"), false},
			{"no client certificate", context.Background(), false},
		} {
			claims := issuermock.NewClaims(t)
			claims.On("GetSubject").Return(mtlsSubject, nil)
			claims.On("GetExpirationTime").Return(jwt.NewNumericDate(time.Now().Add(time.Hour)), nil).Maybe()
			iss := issuermock.NewIssuer(t)
			iss.On("ValidateRefreshToken", "refresh").Return(claims, nil)
			if tc.ok {
				iss.On("IssueAccessToken", mtlsSubject, mock.Anything).Return("access", nil)
			}
			auths, err := NewServer(queues, "argocd", spiffeMethods(t), iss)
			require.NoError(t, err)
			nr, err := auths.RefreshToken(tc.ctx, &authapi.RefreshTokenRequest{RefreshToken: "refresh"})
			if tc.ok {
				require.NoError(t, err, tc.name)
				assert.Equal(t, "access", nr.AccessToken, tc.name)
			} else {
				assert.ErrorIs(t, err, errAuthenticationFailed, tc.name)
				assert.Nil(t, nr, tc.name)
			}
		}
	})

	t.Run("No refresh token supplied", func(t *testing.T) {
		methods := auth.NewMethods()

		issuer := issuermock.NewIssuer(t)
		auths, err := NewServer(queues, "argocd", methods, issuer)
		require.NoError(t, err)
		nr, err := auths.RefreshToken(context.TODO(), &authapi.RefreshTokenRequest{})
		require.Error(t, err)
		require.Nil(t, nr)
	})

	t.Run("Verification of refresh token fails", func(t *testing.T) {
		methods := auth.NewMethods()

		issuer := issuermock.NewIssuer(t)
		issuer.On("ValidateRefreshToken", "refresh").Return(nil, fmt.Errorf("oops"))

		auths, err := NewServer(queues, "argocd", methods, issuer)
		require.NoError(t, err)
		nr, err := auths.RefreshToken(context.TODO(), &authapi.RefreshTokenRequest{RefreshToken: "refresh"})
		require.Error(t, err)
		require.Nil(t, nr)
	})

	t.Run("No subject in refresh token", func(t *testing.T) {
		methods := auth.NewMethods()

		claims := issuermock.NewClaims(t)
		claims.On("GetSubject").Return("", fmt.Errorf("oops"))

		issuer := issuermock.NewIssuer(t)
		issuer.On("ValidateRefreshToken", "refresh").Return(claims, nil)

		auths, err := NewServer(queues, "argocd", methods, issuer)
		require.NoError(t, err)
		nr, err := auths.RefreshToken(context.TODO(), &authapi.RefreshTokenRequest{RefreshToken: "refresh"})
		require.Error(t, err)
		require.Nil(t, nr)
	})

	t.Run("No expiration date in refresh token", func(t *testing.T) {
		methods := auth.NewMethods()

		claims := issuermock.NewClaims(t)
		claims.On("GetSubject").Return(encodedSubject, nil)
		claims.On("GetExpirationTime").Return(nil, fmt.Errorf("oops"))

		issuer := issuermock.NewIssuer(t)
		issuer.On("ValidateRefreshToken", "refresh").Return(claims, nil)

		auths, err := NewServer(queues, "argocd", methods, issuer)
		require.NoError(t, err)
		nr, err := auths.RefreshToken(context.TODO(), &authapi.RefreshTokenRequest{RefreshToken: "refresh"})
		require.Error(t, err)
		require.Nil(t, nr)
	})

	t.Run("Error issuing token", func(t *testing.T) {
		methods := auth.NewMethods()

		claims := issuermock.NewClaims(t)
		claims.On("GetSubject").Return(encodedSubject, nil)
		claims.On("GetExpirationTime").Return(jwt.NewNumericDate(time.Now().Add(1*time.Hour)), nil)

		issuer := issuermock.NewIssuer(t)
		issuer.On("ValidateRefreshToken", "refresh").Return(claims, nil)
		issuer.On("IssueAccessToken", encodedSubject, mock.Anything).Return("", fmt.Errorf("ooops"))

		auths, err := NewServer(queues, "argocd", methods, issuer)
		require.NoError(t, err)
		nr, err := auths.RefreshToken(context.TODO(), &authapi.RefreshTokenRequest{RefreshToken: "refresh"})
		require.Error(t, err)
		require.Nil(t, nr)
	})

}

// spiffeMethods returns auth methods that take the mTLS agent ID from a SPIFFE
// URI SAN, which --client-cert-subject-match (CN only) does not support.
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
