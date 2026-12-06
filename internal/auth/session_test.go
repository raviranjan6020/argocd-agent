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
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// fakePeerMethod returns a fixed agent ID, standing in for the mTLS method.
type fakePeerMethod struct {
	id    string
	err   error
	calls int
}

func (f *fakePeerMethod) Init() error { return nil }

func (f *fakePeerMethod) Authenticate(_ context.Context, _ Credentials) (string, error) {
	f.calls++
	return f.id, f.err
}

func Test_VerifySessionPeer(t *testing.T) {
	methodsWith := func(m Method) *Methods {
		ms := NewMethods()
		require.NoError(t, ms.RegisterMethod(MethodMTLS, m))
		return ms
	}

	t.Run("session from another method is not checked", func(t *testing.T) {
		for _, method := range []string{"", MethodUserPass, MethodHeader} {
			m := &fakePeerMethod{id: "agent-a"}
			err := VerifySessionPeer(context.Background(), methodsWith(m), &AuthSubject{ClientID: "agent-b", Method: method})
			assert.NoError(t, err, "method %q", method)
			assert.Zero(t, m.calls, "method %q must not read the client certificate", method)
		}
	})

	t.Run("mtls session on a connection of the same agent", func(t *testing.T) {
		m := &fakePeerMethod{id: "agent-a"}
		err := VerifySessionPeer(context.Background(), methodsWith(m), &AuthSubject{ClientID: "agent-a", Method: MethodMTLS})
		assert.NoError(t, err)
		assert.Equal(t, 1, m.calls)
	})

	t.Run("mtls session on a connection of another agent", func(t *testing.T) {
		m := &fakePeerMethod{id: "agent-a"}
		err := VerifySessionPeer(context.Background(), methodsWith(m), &AuthSubject{ClientID: "agent-b", Method: MethodMTLS})
		assert.ErrorContains(t, err, `client certificate agent ID "agent-a" does not match session agent ID "agent-b"`)
	})

	t.Run("mtls session without a usable client certificate", func(t *testing.T) {
		m := &fakePeerMethod{err: errors.New("certificate is blocklisted")}
		err := VerifySessionPeer(context.Background(), methodsWith(m), &AuthSubject{ClientID: "agent-a", Method: MethodMTLS})
		assert.ErrorContains(t, err, "certificate is blocklisted")
	})

	t.Run("mtls session but mtls method not configured", func(t *testing.T) {
		err := VerifySessionPeer(context.Background(), NewMethods(), &AuthSubject{ClientID: "agent-a", Method: MethodMTLS})
		assert.ErrorContains(t, err, "not configured")
		err = VerifySessionPeer(context.Background(), nil, &AuthSubject{ClientID: "agent-a", Method: MethodMTLS})
		assert.ErrorContains(t, err, "not configured")
	})
}
