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
	"encoding/json"
	"net"
	"net/url"
	"regexp"
	"testing"

	"github.com/argoproj-labs/argocd-agent/internal/auth"
	"github.com/argoproj-labs/argocd-agent/internal/auth/mtls"
	issuermock "github.com/argoproj-labs/argocd-agent/internal/issuer/mocks"
	"github.com/argoproj-labs/argocd-agent/internal/queue"
	"github.com/argoproj-labs/argocd-agent/pkg/types"
	"github.com/golang-jwt/jwt/v5"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/peer"
	"google.golang.org/grpc/status"
)

// Test_Server_authenticate_MTLSSessionBinding covers issue #1260: an access
// token issued over mTLS is only accepted on a connection whose client
// certificate resolves to the same agent, without --client-cert-subject-match.
func Test_Server_authenticate_MTLSSessionBinding(t *testing.T) {
	newServer := func(t *testing.T, subject auth.AuthSubject) *Server {
		subjectJSON, err := json.Marshal(subject)
		require.NoError(t, err)
		iss := issuermock.NewIssuer(t)
		iss.On("ValidateAccessToken", "token").Return(&jwt.MapClaims{"sub": string(subjectJSON)}, nil)
		ms := auth.NewMethods()
		m := mtls.NewMTLSAuthentication(regexp.MustCompile(`^spiffe://example\.org/agent/([a-z0-9-]+)$`), mtls.IdentitySourceURI)
		require.NoError(t, ms.RegisterMethod(auth.MethodMTLS, m))
		return &Server{
			issuer:       iss,
			namespace:    "argocd",
			queues:       queue.NewSendRecvQueues(),
			authMethods:  ms,
			options:      &ServerOptions{requireClientCerts: true, clientCertSubjectMatch: false},
			namespaceMap: make(map[string]types.AgentMode),
		}
	}
	ctxWithCert := func(t *testing.T, agent string) context.Context {
		u, err := url.Parse("spiffe://example.org/agent/" + agent)
		require.NoError(t, err)
		cert := &x509.Certificate{URIs: []*url.URL{u}}
		p := &peer.Peer{Addr: &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 4242}, AuthInfo: credentials.TLSInfo{State: tls.ConnectionState{VerifiedChains: [][]*x509.Certificate{{cert}}}}}
		ctx := peer.NewContext(context.Background(), p)
		return metadata.NewIncomingContext(ctx, metadata.New(map[string]string{"authorization": "token"}))
	}

	t.Run("mtls session on its own agent's connection", func(t *testing.T) {
		s := newServer(t, auth.AuthSubject{ClientID: "agent-a", Mode: "managed", Method: auth.MethodMTLS})
		ctx, err := s.authenticate(ctxWithCert(t, "agent-a"))
		require.NoError(t, err)
		assert.NotNil(t, ctx)
	})

	t.Run("mtls session on another agent's connection", func(t *testing.T) {
		s := newServer(t, auth.AuthSubject{ClientID: "agent-b", Mode: "managed", Method: auth.MethodMTLS})
		ctx, err := s.authenticate(ctxWithCert(t, "agent-a"))
		assert.Nil(t, ctx)
		assert.Equal(t, codes.Unauthenticated, status.Code(err))
		assert.False(t, s.queues.HasQueuePair("agent-b"), "no queue must be created for a rejected session")
	})

	t.Run("token without method keeps the previous behaviour", func(t *testing.T) {
		s := newServer(t, auth.AuthSubject{ClientID: "agent-b", Mode: "managed"})
		ctx, err := s.authenticate(ctxWithCert(t, "agent-a"))
		require.NoError(t, err)
		assert.NotNil(t, ctx)
	})
}
