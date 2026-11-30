package k8sutil

import (
	"fmt"

	"github.com/ohsu-comp-bio/funnel/config"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"
)

// NewK8sClient returns a new Kubernetes client.
func NewK8sClient(conf *config.Config) (*kubernetes.Clientset, error) {
	return NewClientset(conf.Kubernetes.APIServerURL)
}

// NewClientset returns a Kubernetes client built from the in-cluster config.
// If apiServerURL is non-empty, it overrides the default API server address.
func NewClientset(apiServerURL string) (*kubernetes.Clientset, error) {
	kubeconfig, err := rest.InClusterConfig()
	if err != nil {
		return nil, fmt.Errorf("building in-cluster kubeconfig: %v", err)
	}

	if apiServerURL != "" {
		kubeconfig.Host = apiServerURL
	}

	return kubernetes.NewForConfig(kubeconfig)
}
