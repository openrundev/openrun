// Copyright (c) ClaceIO, LLC
// SPDX-License-Identifier: Apache-2.0

package container

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	autoscalingv1 "k8s.io/api/autoscaling/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	meta "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/rest"
)

// TestKubeClientAPIGroups runs the typed clients against a stub API server,
// covering each API group OpenRun calls. kubeClient is assembled by hand from
// the per-group clients, so this checks the real request and decode paths
// that the fake clientset bypasses.
func TestKubeClientAPIGroups(t *testing.T) {
	responses := map[string]string{
		"GET /version":                                                      `{"gitVersion":"v1.33.1","platform":"linux/amd64"}`,
		"GET /api/v1/namespaces/ns/pods":                                    `{"kind":"PodList","apiVersion":"v1","items":[{"metadata":{"name":"p1"},"status":{"phase":"Running"}}]}`,
		"GET /api/v1/nodes":                                                 `{"kind":"NodeList","apiVersion":"v1","items":[{"metadata":{"name":"n1"}}]}`,
		"GET /apis/apps/v1/namespaces/ns/deployments/d":                     `{"kind":"Deployment","apiVersion":"apps/v1","metadata":{"name":"d"},"spec":{"replicas":3}}`,
		"GET /apis/apps/v1/namespaces/ns/deployments/d/scale":               `{"kind":"Scale","apiVersion":"autoscaling/v1","metadata":{"name":"d"},"spec":{"replicas":3}}`,
		"PUT /apis/apps/v1/namespaces/ns/deployments/d/scale":               `{"kind":"Scale","apiVersion":"autoscaling/v1","metadata":{"name":"d"},"spec":{"replicas":5}}`,
		"GET /apis/autoscaling/v2/namespaces/ns/horizontalpodautoscalers/h": `{"kind":"HorizontalPodAutoscaler","apiVersion":"autoscaling/v2","metadata":{"name":"h"},"spec":{"maxReplicas":4}}`,
		"GET /apis/batch/v1/namespaces/ns/jobs/j":                           `{"kind":"Job","apiVersion":"batch/v1","metadata":{"name":"j"},"status":{"succeeded":1}}`,
		"GET /apis/discovery.k8s.io/v1/namespaces/ns/endpointslices":        `{"kind":"EndpointSliceList","apiVersion":"discovery.k8s.io/v1","items":[{"metadata":{"name":"e1"},"addressType":"IPv4"}]}`,
		"POST /api/v1/namespaces/ns/secrets":                                `{"kind":"Secret","apiVersion":"v1","metadata":{"name":"s"},"data":{"k":"dg=="}}`,
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if resp, ok := responses[r.Method+" "+r.URL.Path]; ok {
			_, _ = w.Write([]byte(resp))
			return
		}
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte(`{"kind":"Status","apiVersion":"v1","status":"Failure","reason":"NotFound","code":404}`))
	}))
	defer server.Close()

	client, err := newKubeClient(&rest.Config{Host: server.URL})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()

	version, err := serverVersion(ctx, client)
	if err != nil || version.GitVersion != "v1.33.1" || version.Platform != "linux/amd64" {
		t.Fatalf("server version: %v %+v", err, version)
	}
	pods, err := client.CoreV1().Pods("ns").List(ctx, meta.ListOptions{LabelSelector: "app=x"})
	if err != nil || len(pods.Items) != 1 || pods.Items[0].Status.Phase != corev1.PodRunning {
		t.Fatalf("pods: %v %+v", err, pods)
	}
	nodes, err := client.CoreV1().Nodes().List(ctx, meta.ListOptions{})
	if err != nil || len(nodes.Items) != 1 || nodes.Items[0].Name != "n1" {
		t.Fatalf("nodes: %v %+v", err, nodes)
	}
	deployment, err := client.AppsV1().Deployments("ns").Get(ctx, "d", meta.GetOptions{})
	if err != nil || deployment.Spec.Replicas == nil || *deployment.Spec.Replicas != 3 {
		t.Fatalf("deployment: %v %+v", err, deployment)
	}
	scale, err := client.AppsV1().Deployments("ns").GetScale(ctx, "d", meta.GetOptions{})
	if err != nil || scale.Spec.Replicas != 3 {
		t.Fatalf("get scale: %v %+v", err, scale)
	}
	scale, err = client.AppsV1().Deployments("ns").UpdateScale(ctx, "d", &autoscalingv1.Scale{
		ObjectMeta: meta.ObjectMeta{Name: "d"},
		Spec:       autoscalingv1.ScaleSpec{Replicas: 5},
	}, meta.UpdateOptions{})
	if err != nil || scale.Spec.Replicas != 5 {
		t.Fatalf("update scale: %v %+v", err, scale)
	}
	hpa, err := client.AutoscalingV2().HorizontalPodAutoscalers("ns").Get(ctx, "h", meta.GetOptions{})
	if err != nil || hpa.Spec.MaxReplicas != 4 {
		t.Fatalf("hpa: %v %+v", err, hpa)
	}
	job, err := client.BatchV1().Jobs("ns").Get(ctx, "j", meta.GetOptions{})
	if err != nil || job.Status.Succeeded != 1 {
		t.Fatalf("job: %v %+v", err, job)
	}
	slices, err := client.DiscoveryV1().EndpointSlices("ns").List(ctx, meta.ListOptions{})
	if err != nil || len(slices.Items) != 1 || slices.Items[0].Name != "e1" {
		t.Fatalf("endpoint slices: %v %+v", err, slices)
	}
	secret, err := client.CoreV1().Secrets("ns").Create(ctx, &corev1.Secret{
		ObjectMeta: meta.ObjectMeta{Name: "s"},
		Data:       map[string][]byte{"k": []byte("v")},
	}, meta.CreateOptions{})
	if err != nil || string(secret.Data["k"]) != "v" {
		t.Fatalf("secret: %v %+v", err, secret)
	}
	_, err = client.CoreV1().Secrets("ns").Get(ctx, "missing", meta.GetOptions{})
	if !apierrors.IsNotFound(err) {
		t.Fatalf("expected a not found error, got %v", err)
	}
}
