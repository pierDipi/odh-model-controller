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

func TestGridFlowControlHeaders(t *testing.T) {
	const gridUser = "system:serviceaccount:grid-system:grid-client"
	const issuer = "https://issuer.example.com"
	loader := resources.NewKServeAuthPolicyTemplateLoader(nil)
	target := resources.AuthPolicyTarget{Kind: "Gateway", Name: "gateway", Namespace: "infra", AuthType: constants.UserDefined}
	baseline, err := loader.Load(context.Background(), target, resources.WithAudiences([]string{issuer}))
	require.NoError(t, err)
	policy, err := loader.Load(context.Background(), target, resources.WithAudiences([]string{issuer}),
		resources.WithGridFlowControlHeaders("grid-system", "grid-client"))
	require.NoError(t, err)
	require.Equal(t, baseline.Spec.AuthScheme.Authorization, policy.Spec.AuthScheme.Authorization)

	responseHeaders := policy.Spec.AuthScheme.Response.Success.Headers
	for header, expression := range map[string]string{
		"x-llm-d-inference-fairness-id":    "auth.identity.fairness",
		"x-llm-d-inference-objective":      "auth.identity.objective",
		"x-llm-d-inference-priority-class": "auth.identity.priorityClass",
		"x-request-id":                     "auth.identity.requestId",
	} {
		require.Contains(t, responseHeaders, header)
		require.Equal(t, expression, string(responseHeaders[header].Plain.Expression), header)
	}
	require.Equal(
		t,
		baseline.Spec.AuthScheme.Response.Success.Headers["x-gateway-inference-fairness-id"],
		responseHeaders["x-gateway-inference-fairness-id"],
	)
	require.Equal(
		t,
		baseline.Spec.AuthScheme.Response.Success.Headers["x-gateway-inference-objective"],
		responseHeaders["x-gateway-inference-objective"],
	)
	require.NotContains(t, responseHeaders, "x-maas-identity-resolution-outcome")
	require.NotContains(
		t,
		policy.Spec.AuthScheme.Authentication["kubernetes-user"].Overrides,
		"identityResolutionOutcome",
	)
	require.Len(t, responseHeaders["x-request-id"].Conditions, 1)
	require.Equal(t, `auth.identity.requestId != ""`, responseHeaders["x-request-id"].Conditions[0].Predicate)

	env, err := cel.NewEnv(cel.Variable("auth", cel.DynType), cel.Variable("request", cel.DynType), ext.Strings())
	require.NoError(t, err)
	evaluate := func(t *testing.T, expression, user string, headers map[string]string) string {
		t.Helper()
		ast, issues := env.Compile(expression)
		require.NoError(t, issues.Err(), expression)
		program, err := env.Program(ast)
		require.NoError(t, err, expression)
		value, _, err := program.Eval(map[string]interface{}{
			"auth":    map[string]interface{}{"identity": map[string]interface{}{"user": map[string]interface{}{"username": user}}},
			"request": map[string]interface{}{"headers": headers},
		})
		require.NoError(t, err, expression)
		result, ok := value.Value().(string)
		require.True(t, ok, "expression %s returned %#v", expression, value.Value())
		return result
	}
	overrides := func(t *testing.T, user string, headers map[string]string) map[string]string {
		t.Helper()
		result := map[string]string{}
		for _, name := range []string{"fairness", "objective", "priorityClass", "requestId"} {
			result[name] = evaluate(t,
				string(policy.Spec.AuthScheme.Authentication["kubernetes-user"].Overrides[name].Expression), user, headers)
		}
		return result
	}

	tests := []struct {
		name     string
		user     string
		headers  map[string]string
		expected map[string]string
	}{
		{
			name: "canonical headers are preserved",
			user: gridUser,
			headers: map[string]string{
				"x-llm-d-inference-fairness-id":    "tenant-a",
				"x-llm-d-inference-objective":      "premium",
				"x-llm-d-inference-priority-class": "sheddable",
				"x-request-id":                     "request-123",
			},
			expected: map[string]string{
				"fairness":      "tenant-a",
				"objective":     "premium",
				"priorityClass": "sheddable",
				"requestId":     "request-123",
			},
		},
		{
			name: "legacy headers are preserved",
			user: gridUser,
			headers: map[string]string{
				"x-gateway-inference-fairness-id": "tenant-a",
				"x-gateway-inference-objective":   "premium",
			},
			expected: map[string]string{
				"fairness":      "tenant-a",
				"objective":     "premium",
				"priorityClass": "critical",
				"requestId":     "",
			},
		},
		{
			name: "canonical headers take precedence",
			user: gridUser,
			headers: map[string]string{
				"x-llm-d-inference-fairness-id":   "canonical",
				"x-gateway-inference-fairness-id": "legacy",
				"x-llm-d-inference-objective":     "canonical",
				"x-gateway-inference-objective":   "legacy",
			},
			expected: map[string]string{
				"fairness":      "canonical",
				"objective":     "canonical",
				"priorityClass": "critical",
				"requestId":     "",
			},
		},
		{
			name: "missing headers use local defaults",
			user: gridUser,
			expected: map[string]string{
				"fairness":      issuer,
				"objective":     "grid-system",
				"priorityClass": "critical",
				"requestId":     "",
			},
		},
		{
			name: "other identities keep local defaults",
			user: "alice",
			headers: map[string]string{
				"x-llm-d-inference-fairness-id":    "spoofed",
				"x-llm-d-inference-objective":      "spoofed",
				"x-llm-d-inference-priority-class": "spoofed",
				"x-request-id":                     "spoofed",
			},
			expected: map[string]string{
				"fairness":      issuer,
				"objective":     "authenticated",
				"priorityClass": "critical",
				"requestId":     "",
			},
		},
		{
			name: "a service account in the Grid namespace is not trusted",
			user: "system:serviceaccount:grid-system:other",
			headers: map[string]string{
				"x-llm-d-inference-fairness-id":    "spoofed",
				"x-llm-d-inference-objective":      "spoofed",
				"x-llm-d-inference-priority-class": "spoofed",
				"x-request-id":                     "spoofed",
			},
			expected: map[string]string{
				"fairness":      issuer,
				"objective":     "grid-system",
				"priorityClass": "critical",
				"requestId":     "",
			},
		},
		{
			name: "the Grid service account in another namespace is not trusted",
			user: "system:serviceaccount:other:grid-client",
			headers: map[string]string{
				"x-llm-d-inference-fairness-id":    "spoofed",
				"x-llm-d-inference-objective":      "spoofed",
				"x-llm-d-inference-priority-class": "spoofed",
				"x-request-id":                     "spoofed",
			},
			expected: map[string]string{
				"fairness":      issuer,
				"objective":     "other",
				"priorityClass": "critical",
				"requestId":     "",
			},
		},
		{
			name: "merged request IDs use the first safe value",
			user: gridUser,
			headers: map[string]string{
				"x-request-id": "request-a,request-b",
			},
			expected: map[string]string{
				"fairness":      issuer,
				"objective":     "grid-system",
				"priorityClass": "critical",
				"requestId":     "request-a",
			},
		},
		{
			name:     "unsafe request IDs are ignored",
			user:     gridUser,
			headers:  map[string]string{"x-request-id": "request\nid"},
			expected: map[string]string{"fairness": issuer, "objective": "grid-system", "priorityClass": "critical", "requestId": ""},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			require.Equal(t, tc.expected, overrides(t, tc.user, tc.headers))
		})
	}

	t.Run("custom objective fallback", func(t *testing.T) {
		custom, err := loader.Load(context.Background(), target,
			resources.WithObjectiveExpression("'custom-objective'"), resources.WithGridFlowControlHeaders("grid-system", "grid-client"))
		require.NoError(t, err)
		expression := string(custom.Spec.AuthScheme.Authentication["kubernetes-user"].Overrides["objective"].Expression)
		require.Equal(t, "custom-objective", evaluate(t, expression, gridUser, map[string]string{}))
		require.Equal(t, "tenant-a", evaluate(t, expression, gridUser,
			map[string]string{"x-llm-d-inference-objective": "tenant-a"}))
	})

	for _, identity := range [][2]string{{"", "grid-client"}, {"grid-system", ""}} {
		unchanged, err := loader.Load(context.Background(), target, resources.WithAudiences([]string{issuer}),
			resources.WithGridFlowControlHeaders(identity[0], identity[1]))
		require.NoError(t, err)
		require.Equal(t, baseline, unchanged)
	}
}
