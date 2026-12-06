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
	"fmt"
)

// VerifySessionPeer checks that a session issued by the mTLS method is used on
// a connection whose client certificate resolves to the same agent. The agent
// ID is derived with the configured mTLS method, so subject, URI SAN and
// blocklist rules are the same as at authentication time. Sessions issued by
// other methods are not checked.
func VerifySessionPeer(ctx context.Context, methods *Methods, subject *AuthSubject) error {
	if subject.Method != MethodMTLS {
		return nil
	}
	var mtls Method
	if methods != nil {
		mtls = methods.Method(MethodMTLS)
	}
	if mtls == nil {
		return fmt.Errorf("session was issued by the mtls method, which is not configured")
	}
	peerID, err := mtls.Authenticate(ctx, Credentials{})
	if err != nil {
		return fmt.Errorf("could not get agent ID from client certificate: %w", err)
	}
	if peerID != subject.ClientID {
		return fmt.Errorf("client certificate agent ID %q does not match session agent ID %q", peerID, subject.ClientID)
	}
	return nil
}
