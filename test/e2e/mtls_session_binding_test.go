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

package e2e

import (
	"context"
	"crypto/tls"
	"testing"
	"time"

	"github.com/argoproj-labs/argocd-agent/internal/auth"
	"github.com/argoproj-labs/argocd-agent/internal/config"
	"github.com/argoproj-labs/argocd-agent/internal/tlsutil"
	"github.com/argoproj-labs/argocd-agent/internal/version"
	"github.com/argoproj-labs/argocd-agent/pkg/api/grpc/authapi"
	"github.com/argoproj-labs/argocd-agent/pkg/api/grpc/eventstreamapi"
	"github.com/argoproj-labs/argocd-agent/pkg/types"
	"github.com/argoproj-labs/argocd-agent/test/e2e/fixture"
	"github.com/stretchr/testify/suite"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"
)

// MTLSSessionBindingTestSuite checks that tokens of an mTLS session are only
// accepted on a connection whose client certificate belongs to the same agent.
// Based on the reproducer in https://github.com/argoproj-labs/argocd-agent/issues/1260.
type MTLSSessionBindingTestSuite struct {
	fixture.BaseSuite
}

func TestMTLSSessionBinding(t *testing.T) {
	fixture.SkipIfAgentInClusterEnvVarIsSet(t)
	suite.Run(t, new(MTLSSessionBindingTestSuite))
}

// dialAs opens a gRPC connection to the principal with the client
// certificate of the agent installed in the given cluster and namespace.
func (s *MTLSSessionBindingTestSuite) dialAs(ctx context.Context, cfg *rest.Config, namespace string) *grpc.ClientConn {
	kubeClient, err := kubernetes.NewForConfig(cfg)
	s.Require().NoError(err)
	clientCert, err := tlsutil.TLSCertFromSecret(ctx, kubeClient, namespace, config.SecretNameAgentClientCert)
	s.Require().NoError(err)
	rootCAs, err := tlsutil.X509CertPoolFromSecret(ctx, kubeClient, namespace, config.SecretNamePrincipalCA, "tls.crt", "ca.crt")
	s.Require().NoError(err)
	conn, err := grpc.NewClient("127.0.0.1:8443", grpc.WithTransportCredentials(credentials.NewTLS(&tls.Config{
		RootCAs:      rootCAs,
		Certificates: []tls.Certificate{clientCert},
		MinVersion:   tls.VersionTLS13,
	})))
	s.Require().NoError(err)
	s.T().Cleanup(func() { _ = conn.Close() })
	return conn
}

func (s *MTLSSessionBindingTestSuite) Test_TokensAreBoundToClientCertificate() {
	ctx, cancel := context.WithTimeout(s.Ctx, 45*time.Second)
	defer cancel()

	managedConn := s.dialAs(ctx, s.ManagedAgentClient.Config, fixture.ManagedAgentNamespace)
	autonomousConn := s.dialAs(ctx, s.AutonomousAgentClient.Config, fixture.AutonomousAgentNamespace)

	session, err := authapi.NewAuthenticationClient(managedConn).Authenticate(ctx, &authapi.AuthRequest{
		Method:         auth.MethodMTLS,
		Mode:           types.AgentModeManaged.String(),
		Version:        version.New("argocd-agent").Version(),
		AgentNamespace: fixture.ManagedAgentNamespace,
	})
	s.Require().NoError(err)

	// An empty Push exercises stream authorization while the running agents
	// keep their Subscribe streams.
	push := func(conn *grpc.ClientConn, token string) error {
		stream, err := eventstreamapi.NewEventStreamClient(conn).Push(metadata.AppendToOutgoingContext(ctx, "authorization", token))
		if err != nil {
			return err
		}
		_, err = stream.CloseAndRecv()
		return err
	}

	s.Require().NoError(push(managedConn, session.GetAccessToken()), "token must work on the managed agent's own connection")

	s.Require().Equal(codes.Unauthenticated, status.Code(push(autonomousConn, session.GetAccessToken())),
		"the managed agent's access token must be rejected on the autonomous agent's connection")

	_, err = authapi.NewAuthenticationClient(autonomousConn).RefreshToken(ctx, &authapi.RefreshTokenRequest{RefreshToken: session.GetRefreshToken()})
	s.Require().Equal(codes.Unauthenticated, status.Code(err),
		"the managed agent's refresh token must be rejected on the autonomous agent's connection")

	refreshed, err := authapi.NewAuthenticationClient(managedConn).RefreshToken(ctx, &authapi.RefreshTokenRequest{RefreshToken: session.GetRefreshToken()})
	s.Require().NoError(err)
	s.Require().NoError(push(managedConn, refreshed.GetAccessToken()), "refreshed token must work on the managed agent's own connection")
}
