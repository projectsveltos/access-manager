/*
Copyright 2026. projectsveltos.io. All rights reserved.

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

package controllers

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"sync"

	"github.com/go-logr/logr"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/util/sets"
	clusterv1 "sigs.k8s.io/cluster-api/api/core/v1beta2"
	"sigs.k8s.io/controller-runtime/pkg/client"

	libsveltosv1beta1 "github.com/projectsveltos/libsveltos/api/v1beta1"
	logs "github.com/projectsveltos/libsveltos/lib/logsettings"
)

// A tenant admin is a ServiceAccount in the management cluster. Any number of RoleRequests can
// grant permissions to the same tenant admin in the same managed cluster. All of them share one
// ServiceAccount in that managed cluster, so they must all agree on the namespace where it lives.
// (If two RoleRequests asked for different namespaces, two ServiceAccounts would be created and
// Sveltos would have no way to know which one to use for the tenant admin).
//
// This registry enforces that. For each (managed cluster, tenant admin) it records:
//   - the namespace of the ServiceAccount in the managed cluster;
//   - the RoleRequests using it.
//
// The first RoleRequest registering a (managed cluster, tenant admin) decides the namespace. Any other
// RoleRequest asking for a different namespace gets a conflict error, and must report it in the
// ClusterInfo of that cluster. The same RoleRequest can be fine in a cluster and in conflict in another.
//
// The registry only lives in memory. It is rebuilt from the RoleRequests when access-manager starts.

// tenantInCluster identifies a tenant admin in a managed cluster
type tenantInCluster struct {
	// cluster is the id of the managed cluster (type, namespace, name)
	cluster string
	// serviceAccountNamespace/serviceAccountName identify the tenant admin in the management cluster
	serviceAccountNamespace string
	serviceAccountName      string
}

// namespaceRegistration is the namespace in use for a tenant admin in a managed cluster,
// and the RoleRequests using it
type namespaceRegistration struct {
	namespace    string
	roleRequests sets.Set[string]
}

type serviceAccountNamespaceRegistry struct {
	mux           sync.Mutex
	registrations map[tenantInCluster]*namespaceRegistration
}

var (
	namespaceRegistry     *serviceAccountNamespaceRegistry
	namespaceRegistryLock = &sync.Mutex{}
)

// getServiceAccountNamespaceRegistry returns the registry. The first time it is called, the registry
// is built from the RoleRequests currently in the management cluster.
func getServiceAccountNamespaceRegistry(ctx context.Context, c client.Client,
) (*serviceAccountNamespaceRegistry, error) {

	namespaceRegistryLock.Lock()
	defer namespaceRegistryLock.Unlock()

	if namespaceRegistry != nil {
		return namespaceRegistry, nil
	}

	registry := newServiceAccountNamespaceRegistry()
	if err := registry.rebuild(ctx, c); err != nil {
		return nil, err
	}

	namespaceRegistry = registry
	return namespaceRegistry, nil
}

func newServiceAccountNamespaceRegistry() *serviceAccountNamespaceRegistry {
	return &serviceAccountNamespaceRegistry{
		registrations: make(map[tenantInCluster]*namespaceRegistration),
	}
}

func resetServiceAccountNamespaceRegistry() {
	namespaceRegistryLock.Lock()
	defer namespaceRegistryLock.Unlock()

	namespaceRegistry = nil
}

// register records that roleRequest uses its ServiceAccount namespace in cluster.
// It returns an error if a different RoleRequest already registered a different namespace for the same
// tenant admin in this cluster. A RoleRequest which is the only one using the ServiceAccount can change
// the namespace.
func (r *serviceAccountNamespaceRegistry) register(cluster *corev1.ObjectReference,
	roleRequest *libsveltosv1beta1.RoleRequest) error {

	r.mux.Lock()
	defer r.mux.Unlock()

	key := getTenantInCluster(cluster, roleRequest)
	namespace := getManagedClusterServiceAccountNamespace(roleRequest)

	// The tenant admin of a RoleRequest cannot change: but if it did, the RoleRequest would stop
	// using the registration it holds for the previous one.
	r.releaseOtherTenants(key, roleRequest.Name)

	registration, ok := r.registrations[key]
	if !ok {
		r.registrations[key] = &namespaceRegistration{
			namespace:    namespace,
			roleRequests: sets.New(roleRequest.Name),
		}
		return nil
	}

	if registration.namespace == namespace {
		registration.roleRequests.Insert(roleRequest.Name)
		return nil
	}

	if registration.roleRequests.Len() == 1 && registration.roleRequests.Has(roleRequest.Name) {
		registration.namespace = namespace
		return nil
	}

	return fmt.Errorf("conflict: RoleRequest %s asks for namespace %q for ServiceAccount %s/%s in this cluster, "+
		"but RoleRequest(s) %s already use namespace %q. "+
		"All RoleRequests for the same ServiceAccount must use the same namespace in a given cluster",
		roleRequest.Name, namespace, key.serviceAccountNamespace, key.serviceAccountName,
		strings.Join(sets.List(registration.roleRequests.Clone().Delete(roleRequest.Name)), ","),
		registration.namespace)
}

// isRegistered returns true if roleRequest is registered in cluster with the namespace it currently asks for.
func (r *serviceAccountNamespaceRegistry) isRegistered(cluster *corev1.ObjectReference,
	roleRequest *libsveltosv1beta1.RoleRequest) bool {

	r.mux.Lock()
	defer r.mux.Unlock()

	registration, ok := r.registrations[getTenantInCluster(cluster, roleRequest)]
	if !ok {
		return false
	}

	return registration.namespace == getManagedClusterServiceAccountNamespace(roleRequest) &&
		registration.roleRequests.Has(roleRequest.Name)
}

// release removes roleRequest from cluster. When no RoleRequest is left for a tenant admin,
// the namespace is free to be chosen again.
func (r *serviceAccountNamespaceRegistry) release(cluster *corev1.ObjectReference, roleRequestName string) {
	r.mux.Lock()
	defer r.mux.Unlock()

	clusterID := getClusterID(cluster)
	for key, registration := range r.registrations {
		if key.cluster != clusterID {
			continue
		}
		registration.roleRequests.Delete(roleRequestName)
		if registration.roleRequests.Len() == 0 {
			delete(r.registrations, key)
		}
	}
}

// releaseOtherTenants removes roleRequestName, in the cluster of keepKey, from all registrations
// but the one for keepKey. Mutex must be held by the caller.
func (r *serviceAccountNamespaceRegistry) releaseOtherTenants(keepKey tenantInCluster, roleRequestName string) {
	for key, registration := range r.registrations {
		if key.cluster != keepKey.cluster || key == keepKey {
			continue
		}
		registration.roleRequests.Delete(roleRequestName)
		if registration.roleRequests.Len() == 0 {
			delete(r.registrations, key)
		}
	}
}

// rebuild registers the namespaces currently in use by the existing RoleRequests.
// The registry must give the same answers it gave before access-manager restarted. So RoleRequests which
// are already deployed (or being deployed) in a cluster register first: they hold the namespace. Then all the
// others, oldest first.
func (r *serviceAccountNamespaceRegistry) rebuild(ctx context.Context, c client.Client) error {
	roleRequestList := &libsveltosv1beta1.RoleRequestList{}
	if err := c.List(ctx, roleRequestList); err != nil {
		return err
	}

	roleRequests := roleRequestList.Items
	sort.Slice(roleRequests, func(i, j int) bool {
		if !roleRequests[i].CreationTimestamp.Equal(&roleRequests[j].CreationTimestamp) {
			return roleRequests[i].CreationTimestamp.Before(&roleRequests[j].CreationTimestamp)
		}
		return roleRequests[i].Name < roleRequests[j].Name
	})

	logger := logr.FromContextOrDiscard(ctx)

	r.registerClusterInfo(roleRequests, isDeployedOrDeploying, logger)
	r.registerClusterInfo(roleRequests, isNotDeployedOrDeploying, logger)

	return nil
}

// registerClusterInfo registers, for each RoleRequest, all the clusters whose ClusterInfo satisfies filter.
func (r *serviceAccountNamespaceRegistry) registerClusterInfo(roleRequests []libsveltosv1beta1.RoleRequest,
	filter func(*libsveltosv1beta1.ClusterInfo) bool, logger logr.Logger) {

	for i := range roleRequests {
		roleRequest := &roleRequests[i]
		for j := range roleRequest.Status.ClusterInfo {
			clusterInfo := &roleRequest.Status.ClusterInfo[j]
			if !filter(clusterInfo) {
				continue
			}
			if err := r.register(&clusterInfo.Cluster, roleRequest); err != nil {
				logger.V(logs.LogInfo).Info(fmt.Sprintf("RoleRequest %s is in conflict in cluster %s/%s: %v",
					roleRequest.Name, clusterInfo.Cluster.Namespace, clusterInfo.Cluster.Name, err))
			}
		}
	}
}

func isDeployedOrDeploying(clusterInfo *libsveltosv1beta1.ClusterInfo) bool {
	return clusterInfo.Status == libsveltosv1beta1.SveltosStatusProvisioning ||
		clusterInfo.Status == libsveltosv1beta1.SveltosStatusProvisioned
}

func isNotDeployedOrDeploying(clusterInfo *libsveltosv1beta1.ClusterInfo) bool {
	return !isDeployedOrDeploying(clusterInfo)
}

func getTenantInCluster(cluster *corev1.ObjectReference, roleRequest *libsveltosv1beta1.RoleRequest) tenantInCluster {
	return tenantInCluster{
		cluster:                 getClusterID(cluster),
		serviceAccountNamespace: roleRequest.Spec.ServiceAccountNamespace,
		serviceAccountName:      roleRequest.Spec.ServiceAccountName,
	}
}

func getClusterID(cluster *corev1.ObjectReference) string {
	return fmt.Sprintf("%s:%s/%s", cluster.Kind, cluster.Namespace, cluster.Name)
}

func getClusterRef(clusterNamespace, clusterName string, clusterType libsveltosv1beta1.ClusterType,
) *corev1.ObjectReference {

	clusterRef := &corev1.ObjectReference{Namespace: clusterNamespace, Name: clusterName}
	if clusterType == libsveltosv1beta1.ClusterTypeSveltos {
		clusterRef.Kind = libsveltosv1beta1.SveltosClusterKind
		clusterRef.APIVersion = libsveltosv1beta1.GroupVersion.String()
	} else {
		clusterRef.Kind = clusterv1.ClusterKind
		clusterRef.APIVersion = clusterv1.GroupVersion.String()
	}
	return clusterRef
}

// verifyServiceAccountNamespaceIsRegistered returns an error unless roleRequest is registered in the cluster
// with the namespace it currently asks for.
func verifyServiceAccountNamespaceIsRegistered(ctx context.Context, c client.Client,
	clusterNamespace, clusterName string, clusterType libsveltosv1beta1.ClusterType,
	roleRequest *libsveltosv1beta1.RoleRequest) error {

	registry, err := getServiceAccountNamespaceRegistry(ctx, c)
	if err != nil {
		return err
	}

	clusterRef := getClusterRef(clusterNamespace, clusterName, clusterType)
	if !registry.isRegistered(clusterRef, roleRequest) {
		return fmt.Errorf("RoleRequest %s is not registered with ServiceAccount namespace %q in cluster %s/%s",
			roleRequest.Name, getManagedClusterServiceAccountNamespace(roleRequest), clusterNamespace, clusterName)
	}
	return nil
}

// releaseServiceAccountNamespace stops tracking roleRequestName in cluster, once it is removed from it.
// If the registry is not built yet, there is nothing to release (it is built from the RoleRequests when needed).
func releaseServiceAccountNamespace(ctx context.Context, c client.Client, cluster *corev1.ObjectReference,
	roleRequestName string) {

	registry, err := getServiceAccountNamespaceRegistry(ctx, c)
	if err != nil {
		logr.FromContextOrDiscard(ctx).V(logs.LogInfo).Info(
			fmt.Sprintf("failed to get ServiceAccount namespace registry: %v", err))
		return
	}
	registry.release(cluster, roleRequestName)
}
