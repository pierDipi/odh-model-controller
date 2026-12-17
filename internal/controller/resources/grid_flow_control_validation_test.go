/*
Copyright 2026.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/

package resources_test

import (
	"context"
	"testing"

	"github.com/google/cel-go/cel"
	"github.com/google/cel-go/ext"
	"github.com/stretchr/testify/require"

	"github.com/opendatahub-io/odh-model-controller/internal/controller/constants"
	"github.com/opendatahub-io/odh-model-controller/internal/controller/resources"
)

func TestGridFlowControlGeneratedExpressions(t *testing.T) {
	const issuer = "https://issuer.example.com"
	loader := resources.NewKServeAuthPolicyTemplateLoader(nil)
	target := resources.AuthPolicyTarget{
		Kind:      "Gateway",
		Name:      "gateway",
		Namespace: "infra",
		AuthType:  constants.UserDefined,
	}
	policy, err := loader.Load(context.Background(), target,
		resources.WithAudiences([]string{issuer}),
		resources.WithObjectiveExpression("'custom-objective'"),
		resources.WithGridClientCertificate("grid-system", "grid-client", "site-a", 8443),
		resources.WithGridFlowControlHeaders("grid-system", "grid-client"),
	)
	require.NoError(t, err)

	env, err := cel.NewEnv(
		cel.Variable("auth", cel.DynType),
		cel.Variable("request", cel.DynType),
		cel.Variable("destination", cel.DynType),
		ext.Strings(),
	)
	require.NoError(t, err)
	evaluate := func(t *testing.T, expression string, auth, request, destination map[string]interface{}) interface{} {
		t.Helper()
		ast, issues := env.Compile(expression)
		require.NoError(t, issues.Err(), expression)
		program, err := env.Program(ast)
		require.NoError(t, err, expression)
		value, _, err := program.Eval(map[string]interface{}{
			"auth":        auth,
			"request":     request,
			"destination": destination,
		})
		require.NoError(t, err, expression)
		return value.Value()
	}

	requestHeaders := map[string]interface{}{
		"x-llm-d-inference-fairness-id":    "tenant-a",
		"x-llm-d-inference-objective":      "premium",
		"x-llm-d-inference-priority-class": "sheddable",
		"x-request-id":                     "request-a,request-b",
		"x-forwarded-client-cert":          "Hash=ab12;URI=spiffe://grid.internal/site/site-a;DNS=site-a.grid.internal",
	}
	identity := func(user map[string]interface{}) map[string]interface{} {
		return map[string]interface{}{
			"anonymous":     false,
			"user":          user,
			"fairness":      "tenant-a",
			"objective":     "premium",
			"priorityClass": "sheddable",
			"requestId":     "request-a",
		}
	}
	gridUser := map[string]interface{}{"username": "system:serviceaccount:grid-system:grid-client"}
	authContext := func(identity map[string]interface{}) map[string]interface{} {
		return map[string]interface{}{"identity": identity}
	}
	tokenAuth := authContext(identity(gridUser))
	certificateIdentity := identity(nil)
	certificateIdentity["anonymous"] = true
	certificateAuth := authContext(certificateIdentity)

	cases := []struct {
		name     string
		authRule string
		auth     map[string]interface{}
	}{
		{name: "TokenReview", authRule: "kubernetes-user", auth: tokenAuth},
		{name: "client certificate", authRule: "grid-site", auth: certificateAuth},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			request := map[string]interface{}{"headers": requestHeaders}
			destination := map[string]interface{}{"port": 8443}
			if tc.authRule == "kubernetes-user" {
				destination["port"] = 9443
			}

			expected := map[string]string{
				"fairness":      "tenant-a",
				"objective":     "premium",
				"priorityClass": "sheddable",
				"requestId":     "request-a",
			}
			for name, want := range expected {
				override := policy.Spec.AuthScheme.Authentication[tc.authRule].Overrides[name]
				require.Empty(t, override.Value.Raw, name)
				got := evaluate(t, string(override.Expression), tc.auth, request, destination)
				require.Equal(t, want, got, name)
			}

			for _, condition := range policy.Spec.AuthScheme.Authentication[tc.authRule].Conditions {
				require.Equal(t, true, evaluate(t, condition.Predicate, tc.auth, request, destination), condition.Predicate)
			}
		})
	}

	responseHeaders := policy.Spec.AuthScheme.Response.Success.Headers
	require.NotContains(t, responseHeaders, "x-maas-identity-resolution-outcome")
	for header, expression := range map[string]string{
		"x-llm-d-inference-fairness-id":    "auth.identity.fairness",
		"x-llm-d-inference-objective":      "auth.identity.objective",
		"x-llm-d-inference-priority-class": "auth.identity.priorityClass",
		"x-request-id":                     "auth.identity.requestId",
	} {
		require.Equal(t, expression, string(responseHeaders[header].Plain.Expression), header)
		require.Equal(t, expectedFlowControlValue(header),
			evaluate(t, string(responseHeaders[header].Plain.Expression), tokenAuth,
				map[string]interface{}{"headers": map[string]interface{}{}},
				map[string]interface{}{"port": 9443}), header)
	}

	requestIDCondition := responseHeaders["x-request-id"].Conditions[0].Predicate
	require.Equal(t, true, evaluate(t, requestIDCondition, tokenAuth,
		map[string]interface{}{"headers": map[string]interface{}{}},
		map[string]interface{}{"port": 9443}))
	withoutRequestIDIdentity := identity(gridUser)
	withoutRequestIDIdentity["requestId"] = ""
	require.Equal(t, false, evaluate(t, requestIDCondition, authContext(withoutRequestIDIdentity),
		map[string]interface{}{"headers": map[string]interface{}{}},
		map[string]interface{}{"port": 9443}))
}

func expectedFlowControlValue(header string) string {
	switch header {
	case "x-llm-d-inference-fairness-id":
		return "tenant-a"
	case "x-llm-d-inference-objective":
		return "premium"
	case "x-llm-d-inference-priority-class":
		return "sheddable"
	case "x-request-id":
		return "request-a"
	default:
		return ""
	}
}
