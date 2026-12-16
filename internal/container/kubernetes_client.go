// Copyright (c) ClaceIO, LLC
// SPDX-License-Identifier: Apache-2.0

package container

import (
	"context"
	"encoding/json"
	"fmt"

	"k8s.io/apimachinery/pkg/version"
	appsv1 "k8s.io/client-go/kubernetes/typed/apps/v1"
	autoscalingv2 "k8s.io/client-go/kubernetes/typed/autoscaling/v2"
	batchv1 "k8s.io/client-go/kubernetes/typed/batch/v1"
	corev1 "k8s.io/client-go/kubernetes/typed/core/v1"
	discoveryv1 "k8s.io/client-go/kubernetes/typed/discovery/v1"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/util/flowcontrol"
)

// kubeClient includes only the Kubernetes API groups used by OpenRun.
// The client-go fake clientset also implements this interface.
type kubeClient interface {
	CoreV1() corev1.CoreV1Interface
	AppsV1() appsv1.AppsV1Interface
	AutoscalingV2() autoscalingv2.AutoscalingV2Interface
	BatchV1() batchv1.BatchV1Interface
	DiscoveryV1() discoveryv1.DiscoveryV1Interface
}

type kubeClients struct {
	corev1        corev1.CoreV1Interface
	appsv1        appsv1.AppsV1Interface
	autoscalingv2 autoscalingv2.AutoscalingV2Interface
	batchv1       batchv1.BatchV1Interface
	discoveryv1   discoveryv1.DiscoveryV1Interface
}

func (c *kubeClients) CoreV1() corev1.CoreV1Interface                      { return c.corev1 }
func (c *kubeClients) AppsV1() appsv1.AppsV1Interface                      { return c.appsv1 }
func (c *kubeClients) AutoscalingV2() autoscalingv2.AutoscalingV2Interface { return c.autoscalingv2 }
func (c *kubeClients) BatchV1() batchv1.BatchV1Interface                   { return c.batchv1 }
func (c *kubeClients) DiscoveryV1() discoveryv1.DiscoveryV1Interface       { return c.discoveryv1 }

func newKubeClient(cfg *rest.Config) (kubeClient, error) {
	// Match client-go's clientset transport and rate limiter sharing.
	config := *cfg
	if config.UserAgent == "" {
		config.UserAgent = rest.DefaultKubernetesUserAgent()
	}
	httpClient, err := rest.HTTPClientFor(&config)
	if err != nil {
		return nil, err
	}
	if config.RateLimiter == nil && config.QPS > 0 {
		if config.Burst <= 0 {
			return nil, fmt.Errorf("positive burst required when Kubernetes QPS is set")
		}
		config.RateLimiter = flowcontrol.NewTokenBucketRateLimiter(config.QPS, config.Burst)
	}
	var clients kubeClients
	clients.corev1, err = corev1.NewForConfigAndClient(&config, httpClient)
	if err != nil {
		return nil, err
	}
	clients.appsv1, err = appsv1.NewForConfigAndClient(&config, httpClient)
	if err != nil {
		return nil, err
	}
	clients.autoscalingv2, err = autoscalingv2.NewForConfigAndClient(&config, httpClient)
	if err != nil {
		return nil, err
	}
	clients.batchv1, err = batchv1.NewForConfigAndClient(&config, httpClient)
	if err != nil {
		return nil, err
	}
	clients.discoveryv1, err = discoveryv1.NewForConfigAndClient(&config, httpClient)
	if err != nil {
		return nil, err
	}
	return &clients, nil
}

// serverVersion reads the API server version from /version. It avoids
// client-go's discovery package, which links the OpenAPI protobuf models.
func serverVersion(ctx context.Context, client kubeClient) (*version.Info, error) {
	body, err := client.CoreV1().RESTClient().Get().AbsPath("/version").Do(ctx).Raw()
	if err != nil {
		return nil, err
	}
	var info version.Info
	if err := json.Unmarshal(body, &info); err != nil {
		return nil, fmt.Errorf("unable to parse the server version: %w", err)
	}
	return &info, nil
}
