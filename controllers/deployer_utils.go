/*
Copyright 2023. projectsveltos.io. All rights reserved.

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
	"strings"
	"time"

	"github.com/go-logr/logr"
	authenticationv1 "k8s.io/api/authentication/v1"
	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"
	apiv1 "k8s.io/client-go/tools/clientcmd/api/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"

	libsveltosv1beta1 "github.com/projectsveltos/libsveltos/api/v1beta1"
	"github.com/projectsveltos/libsveltos/lib/clusterproxy"
	"github.com/projectsveltos/libsveltos/lib/deployer"
	"github.com/projectsveltos/libsveltos/lib/k8s_utils"
	logs "github.com/projectsveltos/libsveltos/lib/logsettings"
	libsveltosroles "github.com/projectsveltos/libsveltos/lib/roles"
	libsveltostemplate "github.com/projectsveltos/libsveltos/lib/template"
)

const (
	separator       = "---\n"
	roleKind        = "Role"
	clusterRoleKind = "ClusterRole"
	// expirationInSecond is the token expiration time.
	saExpirationInSecond = 365 * 24 * 60 * time.Minute
	expirationKey        = "expirationTime"
	roleRequestOKLabel   = "ok"
)

func getServiceAccountToDeploy(roleRequest *libsveltosv1beta1.RoleRequest) *corev1.ServiceAccount {
	saName := libsveltosroles.GetServiceAccountNameInManagedCluster(
		roleRequest.Spec.ServiceAccountNamespace, roleRequest.Spec.ServiceAccountName)

	toDeploy := &corev1.ServiceAccount{
		ObjectMeta: metav1.ObjectMeta{
			Name:      saName,
			Namespace: getManagedClusterServiceAccountNamespace(roleRequest),
			Labels: map[string]string{
				libsveltosv1beta1.RoleRequestLabel: roleRequestOKLabel,
			},
		},
	}
	k8s_utils.AddOwnerReference(toDeploy, roleRequest)

	addTypeInformationToObject(getManagementClusterScheme(), toDeploy)
	return toDeploy
}

// getManagedClusterServiceAccountNamespace returns the namespace, in the managed clusters, of the ServiceAccount
// for roleRequest: the one set in the RoleRequest, the Sveltos namespace otherwise.
func getManagedClusterServiceAccountNamespace(roleRequest *libsveltosv1beta1.RoleRequest) string {
	return libsveltosroles.GetManagedClusterServiceAccountNamespace(roleRequest, getSveltosNamespace())
}

// createServiceAccountInManagedCluster create a ServiceAccount with passed in name in the namespace
// the RoleRequest asks for (by default the projectsveltos namespace). A namespace chosen by the RoleRequest is
// never created: it must already exist. If it does not, an error is returned and the RoleRequest is retried.
// The Sveltos namespace is created when missing: it is Sveltos' own, and in agentless mode there is no agent
// in the managed cluster creating it.
func createServiceAccountInManagedCluster(ctx context.Context, remoteClient client.Client,
	roleRequest *libsveltosv1beta1.RoleRequest) error {

	saNamespace := getManagedClusterServiceAccountNamespace(roleRequest)

	var err error
	if saNamespace == getSveltosNamespace() {
		err = createNamespaceInManagedCluster(ctx, remoteClient, saNamespace)
	} else {
		err = verifyNamespaceExistsInManagedCluster(ctx, remoteClient, saNamespace)
	}
	if err != nil {
		return err
	}

	// Generate the name of the ServiceAccount in the managed cluster.
	saName := libsveltosroles.GetServiceAccountNameInManagedCluster(
		roleRequest.Spec.ServiceAccountNamespace, roleRequest.Spec.ServiceAccountName)
	serviceAccount := &corev1.ServiceAccount{}
	err = remoteClient.Get(ctx, client.ObjectKey{Namespace: saNamespace, Name: saName},
		serviceAccount)
	if err != nil {
		if apierrors.IsNotFound(err) {
			serviceAccount.Namespace = saNamespace
			serviceAccount.Name = saName
			serviceAccount.Labels = map[string]string{libsveltosv1beta1.RoleRequestLabel: roleRequestOKLabel}
			k8s_utils.AddOwnerReference(serviceAccount, roleRequest)
			return remoteClient.Create(ctx, serviceAccount)
		}
		return err
	}
	k8s_utils.AddOwnerReference(serviceAccount, roleRequest)
	return remoteClient.Update(ctx, serviceAccount)
}

// listServiceAccountsInManagedCluster returns the ServiceAccounts, in all namespaces, created for the tenant
// admin of roleRequest and owned by roleRequest.
func listServiceAccountsInManagedCluster(ctx context.Context, remoteClient client.Client,
	roleRequest *libsveltosv1beta1.RoleRequest) ([]corev1.ServiceAccount, error) {

	saName := libsveltosroles.GetServiceAccountNameInManagedCluster(
		roleRequest.Spec.ServiceAccountNamespace, roleRequest.Spec.ServiceAccountName)

	serviceAccountList := &corev1.ServiceAccountList{}
	err := remoteClient.List(ctx, serviceAccountList,
		client.MatchingLabels{libsveltosv1beta1.RoleRequestLabel: roleRequestOKLabel})
	if err != nil {
		return nil, err
	}

	result := make([]corev1.ServiceAccount, 0)
	for i := range serviceAccountList.Items {
		sa := &serviceAccountList.Items[i]
		if sa.Name == saName && k8s_utils.IsOwnerReference(sa, roleRequest) {
			result = append(result, *sa)
		}
	}

	return result, nil
}

// removeServiceAccountsInManagedCluster removes roleRequest from the ServiceAccounts created for it, in any
// namespace but keepNamespace. A ServiceAccount no other RoleRequest is using is deleted.
// Pass an empty keepNamespace to remove roleRequest from all of them.
// This is how the ServiceAccount left behind when the RoleRequest namespace changes is cleaned up.
func removeServiceAccountsInManagedCluster(ctx context.Context, remoteClient client.Client,
	roleRequest *libsveltosv1beta1.RoleRequest, keepNamespace string, logger logr.Logger) error {

	serviceAccounts, err := listServiceAccountsInManagedCluster(ctx, remoteClient, roleRequest)
	if err != nil {
		return err
	}

	for i := range serviceAccounts {
		sa := &serviceAccounts[i]
		if sa.Namespace == keepNamespace {
			continue
		}

		logger.V(logs.LogDebug).Info(fmt.Sprintf("removing serviceaccount %s/%s", sa.Namespace, sa.Name))
		if k8s_utils.IsOnlyOwnerReference(sa, roleRequest) {
			err = remoteClient.Delete(ctx, sa)
		} else {
			k8s_utils.RemoveOwnerReference(sa, roleRequest)
			err = remoteClient.Update(ctx, sa)
		}
		if err != nil && !apierrors.IsNotFound(err) {
			return err
		}
	}

	return nil
}

// getServiceAccountToken returns token for a serviceaccount
func getServiceAccountToken(ctx context.Context, config *rest.Config, saNamespace, saName string,
	expiration int64) (*authenticationv1.TokenRequestStatus, error) {

	treq := &authenticationv1.TokenRequest{
		Spec: authenticationv1.TokenRequestSpec{
			ExpirationSeconds: &expiration,
		},
	}

	clientset, err := kubernetes.NewForConfig(config)
	if err != nil {
		return nil, err
	}

	var tokenRequest *authenticationv1.TokenRequest
	tokenRequest, err = clientset.CoreV1().ServiceAccounts(saNamespace).
		CreateToken(ctx, saName, treq, metav1.CreateOptions{})
	if err != nil {
		return nil, err
	}

	return &tokenRequest.Status, nil
}

func createServiceAccountSecretForCluster(ctx context.Context, config *rest.Config, c client.Client,
	clusterNamespace, clusterName, serviceAccountNamespace, serviceAccountName string,
	clusterType libsveltosv1beta1.ClusterType, roleRequest *libsveltosv1beta1.RoleRequest, logger logr.Logger) error {

	logger = logger.WithValues("serviceaccount", fmt.Sprintf("%s/%s", serviceAccountNamespace, serviceAccountName))
	logger = logger.WithValues("cluster", fmt.Sprintf("%s/%s", clusterNamespace, clusterName))

	saName := libsveltosroles.GetServiceAccountNameInManagedCluster(serviceAccountNamespace, serviceAccountName)

	expiration := int64(saExpirationInSecond.Seconds())
	if roleRequest.Spec.ExpirationSeconds != nil {
		expiration = *roleRequest.Spec.ExpirationSeconds
	}
	// In the managed cluster, get Token for the ServiceAccount
	tokenStatus, err := getServiceAccountToken(ctx, config, getManagedClusterServiceAccountNamespace(roleRequest),
		saName, expiration)
	if err != nil {
		logger.V(logs.LogInfo).Info(fmt.Sprintf("failed to get token for serviceaccount. Err: %v", err))
		return err
	}

	var kubeconfigContent []byte
	kubeconfigContent, err = clusterproxy.GetSecretData(ctx, c, clusterNamespace, clusterName, "", "",
		clusterType, logger)
	if err != nil {
		logger.V(logs.LogInfo).Info(fmt.Sprintf("failed to get kubeconfig for cluster. Err: %v", err))
		return err
	}

	var u *unstructured.Unstructured
	u, err = k8s_utils.GetUnstructured(kubeconfigContent)
	if err != nil {
		logger.V(logs.LogInfo).Info(fmt.Sprintf("failed to unstructured for kind Config. Err: %v", err))
		return err
	}

	configObject := apiv1.Config{}
	err = runtime.DefaultUnstructuredConverter.FromUnstructured(u.UnstructuredContent(), &configObject)
	if err != nil {
		logger.V(logs.LogInfo).Info(fmt.Sprintf("failed to convert unstructured to kind Config. Err: %v", err))
		return err
	}

	if configObject.Clusters == nil || len(configObject.Clusters) > 1 {
		logger.V(logs.LogInfo).Info("malformed configObject.Clusters")
		return err
	}

	caCrt := configObject.Clusters[0].Cluster.CertificateAuthorityData
	server := configObject.Clusters[0].Cluster.Server

	var kubeconfig []byte
	kubeconfig, err = k8s_utils.GetKubeconfigWithUserToken(ctx, []byte(tokenStatus.Token),
		caCrt, serviceAccountName, server)
	if err != nil {
		logger.V(logs.LogInfo).Info(fmt.Sprintf("failed to get kubeconfig: %v", err))
		return err
	}

	// Create a Secret in the management cluster with such Kubeconfig.
	// Anytime add-ons need to be deployed because of a ClusterProfile created by a tenant admin, this Kubeconfig
	// will be used.
	return createSecretWithKubeconfig(ctx, c, roleRequest, clusterNamespace, clusterName,
		clusterType, kubeconfig, tokenStatus, logger)
}

func createSecretWithKubeconfig(ctx context.Context, c client.Client, roleRequest *libsveltosv1beta1.RoleRequest,
	clusterNamespace, clusterName string,
	clusterType libsveltosv1beta1.ClusterType, kubeconfig []byte,
	tokenStatus *authenticationv1.TokenRequestStatus, logger logr.Logger) error {

	secret, err := libsveltosroles.CreateSecret(ctx, c, clusterNamespace, clusterName,
		roleRequest.Spec.ServiceAccountNamespace, roleRequest.Spec.ServiceAccountName, clusterType,
		kubeconfig, roleRequest)
	if err != nil {
		logger.V(logs.LogInfo).Info(fmt.Sprintf("failed to create secret %v", err))
		return err
	}

	// Convert the metav1.Time object to a []byte.
	bytes, err := tokenStatus.ExpirationTimestamp.MarshalJSON()
	if err != nil {
		logger.V(logs.LogInfo).Info(fmt.Sprintf("failed to convert expiration time to JSON %v", err))
		return err
	}

	secret.Data[expirationKey] = bytes
	return c.Update(context.TODO(), secret)
}

func getSecretWithKubeconfig(ctx context.Context, c client.Client, roleRequest *libsveltosv1beta1.RoleRequest,
	clusterNamespace, clusterName string, clusterType libsveltosv1beta1.ClusterType,
	logger logr.Logger) (*corev1.Secret, error) {

	secret, err := libsveltosroles.GetSecret(ctx, c, clusterNamespace, clusterName,
		roleRequest.Spec.ServiceAccountNamespace, roleRequest.Spec.ServiceAccountName, clusterType)
	if err != nil {
		if !apierrors.IsNotFound(err) {
			logger.V(logs.LogInfo).Info("failed to get secret %v", err)
			return nil, err
		}
	}

	return secret, nil
}

func getCurrentExpirationTimeFromSecret(secret *corev1.Secret, logger logr.Logger) (*metav1.Time, error) {
	if secret == nil {
		return nil, nil
	}

	if secret.Data == nil {
		return nil, nil
	}

	expirationTime, ok := secret.Data[expirationKey]
	if !ok {
		return nil, nil
	}

	t := metav1.Time{}
	err := t.UnmarshalJSON(expirationTime)
	if err != nil {
		logger.V(logs.LogInfo).Info(fmt.Sprintf("failed to get expiration time from stored value: %v", err))
		return nil, nil
	}

	return &t, nil
}

func getCurrentExpirationTime(ctx context.Context, c client.Client, roleRequest *libsveltosv1beta1.RoleRequest,
	clusterNamespace, clusterName string, clusterType libsveltosv1beta1.ClusterType,
	logger logr.Logger) (*metav1.Time, error) {

	secret, err := libsveltosroles.GetSecret(ctx, c, clusterNamespace, clusterName,
		roleRequest.Spec.ServiceAccountNamespace, roleRequest.Spec.ServiceAccountName, clusterType)
	if err != nil {
		if !apierrors.IsNotFound(err) {
			logger.V(logs.LogInfo).Info("failed to get secret %v", err)
			return nil, err
		}
	}

	return getCurrentExpirationTimeFromSecret(secret, logger)
}

func isTimeExpired(ctx context.Context, c client.Client, roleRequest *libsveltosv1beta1.RoleRequest,
	clusterNamespace, clusterName string, clusterType libsveltosv1beta1.ClusterType,
	logger logr.Logger) (bool, error) {

	expirationTime, err := getCurrentExpirationTime(ctx, c, roleRequest, clusterNamespace, clusterName,
		clusterType, logger)
	if err != nil {
		logger.V(logs.LogInfo).Info(fmt.Sprintf("failed to get expiration time: %v", err))
		return false, err
	}

	if expirationTime == nil {
		logger.V(logs.LogInfo).Info("expiration time not present")
		return true, nil
	}

	// Get the current time.
	now := time.Now()
	return now.After(expirationTime.Time), nil
}

// verifyNamespaceExistsInManagedCluster returns an error if the namespace does not exist.
// The namespace is not created.
func verifyNamespaceExistsInManagedCluster(ctx context.Context, remoteClient client.Client,
	namespaceName string) error {

	err := remoteClient.Get(ctx, client.ObjectKey{Name: namespaceName}, &corev1.Namespace{})
	if err != nil {
		if apierrors.IsNotFound(err) {
			return fmt.Errorf("namespace %s does not exist in the managed cluster: it must exist for the "+
				"ServiceAccount to be created", namespaceName)
		}
		return err
	}
	return nil
}

// createNamespaceInManagedCluster creates a namespace if it does not exist already
func createNamespaceInManagedCluster(ctx context.Context, remoteClient client.Client,
	namespaceName string) error {

	if namespaceName == "" {
		return nil
	}

	currentNs := &corev1.Namespace{}
	if err := remoteClient.Get(ctx, client.ObjectKey{Name: namespaceName}, currentNs); err != nil {
		if apierrors.IsNotFound(err) {
			ns := &corev1.Namespace{
				ObjectMeta: metav1.ObjectMeta{
					Name: namespaceName,
				},
			}
			return remoteClient.Create(ctx, ns)
		}
		return err
	}
	return nil
}

// collectReferencedObjects collects all referenced configMaps/secrets in control cluster
func collectReferencedObjects(ctx context.Context, c client.Client, cluster *corev1.ObjectReference,
	references []libsveltosv1beta1.PolicyRef, logger logr.Logger) ([]client.Object, error) {

	objects := make([]client.Object, 0)
	for i := range references {
		var err error
		var object client.Object
		reference := &references[i]
		namespace, err := libsveltostemplate.GetReferenceResourceNamespace(ctx, c, cluster.Namespace,
			cluster.Name, reference.Namespace, clusterproxy.GetClusterType(cluster))
		if err != nil {
			return nil, err
		}

		name, err := libsveltostemplate.GetReferenceResourceName(ctx, c, cluster.Namespace,
			cluster.Name, reference.Name, clusterproxy.GetClusterType(cluster))
		if err != nil {
			return nil, err
		}

		if reference.Kind == string(libsveltosv1beta1.ConfigMapReferencedResourceKind) {
			object, err = getConfigMap(ctx, c,
				types.NamespacedName{Namespace: namespace, Name: name})
		} else {
			object, err = getSecret(ctx, c,
				types.NamespacedName{Namespace: namespace, Name: name})
		}
		if err != nil {
			if apierrors.IsNotFound(err) {
				logger.V(logs.LogInfo).Info(fmt.Sprintf("%s %s/%s does not exist yet",
					reference.Kind, namespace, name))
				continue
			}
			return nil, err
		}
		objects = append(objects, object)
	}

	return objects, nil
}

// getConfigMap retrieves any ConfigMap from the given name and namespace.
func getConfigMap(ctx context.Context, c client.Client, configmapName types.NamespacedName) (*corev1.ConfigMap, error) {
	configMap := &corev1.ConfigMap{}
	if err := c.Get(ctx, configmapName, configMap); err != nil {
		return nil, err
	}

	return configMap, nil
}

// getSecret retrieves any Secret from the given secret name and namespace.
func getSecret(ctx context.Context, c client.Client, secretName types.NamespacedName) (*corev1.Secret, error) {
	secret := &corev1.Secret{}
	if err := c.Get(ctx, secretName, secret); err != nil {
		return nil, err
	}
	if secret.Type != libsveltosv1beta1.ClusterProfileSecretType {
		return nil, libsveltosv1beta1.ErrSecretTypeNotSupported
	}

	return secret, nil
}

func deployReferencedResourceInManagedCluster(ctx context.Context, remoteRestConfig *rest.Config, remoteClient client.Client,
	referencedResource client.Object, roleRequest *libsveltosv1beta1.RoleRequest, logger logr.Logger,
) ([]corev1.ObjectReference, error) {

	var deployedResources []corev1.ObjectReference
	var err error
	switch referencedResource.GetObjectKind().GroupVersionKind().Kind {
	case configMapKind:
		configMap := referencedResource.(*corev1.ConfigMap)
		l := logger.WithValues("configMapNamespace", configMap.Namespace, "configMapName", configMap.Name)
		l.V(logs.LogDebug).Info("deploying ConfigMap content")
		deployedResources, err = deployContentOfConfigMap(ctx, remoteRestConfig, remoteClient, configMap, roleRequest, l)
	case secretKind:
		secret := referencedResource.(*corev1.Secret)
		l := logger.WithValues("secretNamespace", secret.Namespace, "secretName", secret.Name)
		l.V(logs.LogDebug).Info("deploying Secret content")
		deployedResources, err = deployContentOfSecret(ctx, remoteRestConfig, remoteClient, secret, roleRequest, l)
	}
	return deployedResources, err
}

// deployContentOfConfigMap deploys ClusterRoles/Roles contained in a ConfigMap.
// Returns an error if one occurred.
func deployContentOfConfigMap(ctx context.Context, remoteConfig *rest.Config, remoteClient client.Client,
	configMap *corev1.ConfigMap, roleRequest *libsveltosv1beta1.RoleRequest, logger logr.Logger,
) ([]corev1.ObjectReference, error) {

	return deployContent(ctx, remoteConfig, remoteClient, configMap, configMap.Data, roleRequest, logger)
}

// deployContentOfSecret deploys ClusterRoles/Roles contained in a Secret.
// Returns an error if one occurred. Otherwise it returns a slice containing the name of
// the policies deployed in the form of kind.group:namespace:name for namespaced policies
// and kind.group::name for cluster wide policies.
func deployContentOfSecret(ctx context.Context, remoteConfig *rest.Config, remoteClient client.Client,
	secret *corev1.Secret, roleRequest *libsveltosv1beta1.RoleRequest, logger logr.Logger,
) ([]corev1.ObjectReference, error) {

	data := make(map[string]string)
	for key, value := range secret.Data {
		data[key] = string(value)
	}

	return deployContent(ctx, remoteConfig, remoteClient, secret, data, roleRequest, logger)
}

// deployContent deploys ClusterRoles/Roles contained in a ConfigMap/Secret.
// data might have one or more keys. Each key might contain a single policy
// or multiple policies separated by '---'
// Returns an error if one occurred.
func deployContent(ctx context.Context, remoteConfig *rest.Config, remoteClient client.Client,
	referencedObject client.Object, data map[string]string, roleRequest *libsveltosv1beta1.RoleRequest,
	logger logr.Logger) ([]corev1.ObjectReference, error) {

	deployedPolicies := make([]corev1.ObjectReference, 0)

	referencedPolicies, err := collectContent(data, logger)
	if err != nil {
		logger.V(logs.LogInfo).Info(fmt.Sprintf("failed to collect content: %v", err))
		return nil, err
	}

	for i := range referencedPolicies {
		policy := referencedPolicies[i]

		if !isClusterRoleOrRole(policy, logger) {
			logger.V(logs.LogInfo).Info("Resource %s %s:%s is not ClusterRole/Role",
				policy.GetKind(), policy.GetNamespace(), policy.GetName())
			continue
		}

		var tmp []corev1.ObjectReference
		tmp, err = deployRole(ctx, remoteConfig, remoteClient, policy, referencedObject, roleRequest, logger)
		if err != nil {
			return nil, err
		}

		deployedPolicies = append(deployedPolicies, tmp...)
	}

	return deployedPolicies, nil
}

func deployRole(ctx context.Context, remoteConfig *rest.Config, remoteClient client.Client,
	policy *unstructured.Unstructured, referencedObject client.Object, roleRequest *libsveltosv1beta1.RoleRequest,
	logger logr.Logger) ([]corev1.ObjectReference, error) {

	// Following labels are added to indentify ConfigMap/Secret causing this resource to be deployed.
	// Those are used to identify conflicts (different ConfigMaps/Secrets) updating same resource.
	// Note, it is possible and OK for different RoleRequest to reference same ConfigMap/Secret.
	addAnnotation(policy, deployer.ReferenceKindAnnotation, referencedObject.GetObjectKind().GroupVersionKind().Kind)
	addAnnotation(policy, deployer.ReferenceNameAnnotation, referencedObject.GetName())
	addAnnotation(policy, deployer.ReferenceNamespaceAnnotation, referencedObject.GetNamespace())

	addLabel(policy, libsveltosv1beta1.RoleRequestLabel, roleRequestOKLabel)

	// If policy is namespaced, create namespace if not already existing
	err := createNamespaceInManagedCluster(ctx, remoteClient, policy.GetNamespace())
	if err != nil {
		return nil, err
	}

	// If policy already exists, just get current version and update it by overridding
	// all metadata and spec.
	// If policy does not exist already, create it
	dr, err := k8s_utils.GetDynamicResourceInterface(remoteConfig, policy.GroupVersionKind(), policy.GetNamespace())
	if err != nil {
		return nil, err
	}

	const defaultTier = 100
	_, err = deployer.ValidateObjectForUpdate(ctx, dr, policy,
		referencedObject.GetObjectKind().GroupVersionKind().Kind, referencedObject.GetNamespace(), referencedObject.GetName(),
		defaultTier, roleRequest)
	if err != nil {
		return nil, err
	}

	k8s_utils.AddOwnerReference(policy, roleRequest)

	err = updateResource(ctx, dr, policy, logger)
	if err != nil {
		return nil, err
	}

	roleRef := corev1.ObjectReference{
		Name:      policy.GetName(),
		Namespace: policy.GetNamespace(),
		Kind:      policy.GetKind(),
	}

	// Create corresponding ClusterRoleBinding/RoleBinding
	if policy.GetKind() == roleKind {
		var roleBindingRef *corev1.ObjectReference
		roleBindingRef, err = deployRoleBinding(ctx, remoteClient, policy, roleRequest, logger)
		return []corev1.ObjectReference{roleRef, *roleBindingRef}, err
	}

	var clusterRoleBindingRef *corev1.ObjectReference
	clusterRoleBindingRef, err = deployClusterRoleBinding(ctx, remoteClient, policy, roleRequest, logger)
	return []corev1.ObjectReference{roleRef, *clusterRoleBindingRef}, err
}

func getRoleBinding(role *unstructured.Unstructured, roleRequest *libsveltosv1beta1.RoleRequest) *rbacv1.RoleBinding {
	saName := libsveltosroles.GetServiceAccountNameInManagedCluster(roleRequest.Spec.ServiceAccountNamespace,
		roleRequest.Spec.ServiceAccountName)

	return &rbacv1.RoleBinding{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: role.GetNamespace(),
			Name:      role.GetName(),
			Labels:    map[string]string{libsveltosv1beta1.RoleRequestLabel: roleRequestOKLabel},
		},
		RoleRef: rbacv1.RoleRef{
			APIGroup: rbacAPIGroup,
			Kind:     roleKind,
			Name:     role.GetName(),
		},
		Subjects: []rbacv1.Subject{
			{
				Kind:      serviceAccountKind,
				Name:      saName,
				Namespace: getManagedClusterServiceAccountNamespace(roleRequest),
			},
		},
	}
}

func getClusterRoleBinding(clusterRole *unstructured.Unstructured, roleRequest *libsveltosv1beta1.RoleRequest) *rbacv1.ClusterRoleBinding {
	saName := libsveltosroles.GetServiceAccountNameInManagedCluster(roleRequest.Spec.ServiceAccountNamespace,
		roleRequest.Spec.ServiceAccountName)

	return &rbacv1.ClusterRoleBinding{
		ObjectMeta: metav1.ObjectMeta{
			Name:   clusterRole.GetName(),
			Labels: map[string]string{libsveltosv1beta1.RoleRequestLabel: roleRequestOKLabel},
		},
		RoleRef: rbacv1.RoleRef{
			APIGroup: rbacAPIGroup,
			Kind:     clusterRoleKind,
			Name:     clusterRole.GetName(),
		},
		Subjects: []rbacv1.Subject{
			{
				Kind:      serviceAccountKind,
				Name:      saName,
				Namespace: getManagedClusterServiceAccountNamespace(roleRequest),
			},
		},
	}
}

func deployRoleBinding(ctx context.Context, remoteClient client.Client,
	role *unstructured.Unstructured, roleRequest *libsveltosv1beta1.RoleRequest,
	logger logr.Logger) (*corev1.ObjectReference, error) {

	roleBinding := getRoleBinding(role, roleRequest)

	roleBindingRef := &corev1.ObjectReference{
		Name:      roleBinding.Name,
		Namespace: roleBinding.Namespace,
		Kind:      roleKind,
	}

	currentRoleBinding := &rbacv1.RoleBinding{}
	err := remoteClient.Get(ctx, types.NamespacedName{Namespace: roleBinding.Namespace, Name: roleBinding.Name},
		currentRoleBinding)
	if err != nil {
		if apierrors.IsNotFound(err) {
			logger.V(logs.LogDebug).Info("creating roleBinding")
			return roleBindingRef, remoteClient.Create(ctx, roleBinding)
		}
		return nil, err
	}

	currentRoleBinding.RoleRef = roleBinding.RoleRef
	currentRoleBinding.Subjects = roleBinding.Subjects
	currentRoleBinding.Labels = map[string]string{libsveltosv1beta1.RoleRequestLabel: roleRequestOKLabel}
	logger.V(logs.LogDebug).Info("updating roleBinding")
	return roleBindingRef, remoteClient.Update(ctx, currentRoleBinding)
}

func deployClusterRoleBinding(ctx context.Context, remoteClient client.Client,
	clusterRole *unstructured.Unstructured, roleRequest *libsveltosv1beta1.RoleRequest,
	logger logr.Logger) (*corev1.ObjectReference, error) {

	clusterRoleBinding := getClusterRoleBinding(clusterRole, roleRequest)

	clusterRoleBindingRef := &corev1.ObjectReference{
		Name:      clusterRoleBinding.Name,
		Namespace: clusterRoleBinding.Namespace,
		Kind:      clusterRoleKind,
	}

	currentClusterRoleBinding := &rbacv1.ClusterRoleBinding{}
	err := remoteClient.Get(ctx,
		types.NamespacedName{Namespace: clusterRoleBinding.Namespace, Name: clusterRoleBinding.Name},
		currentClusterRoleBinding)
	if err != nil {
		if apierrors.IsNotFound(err) {
			logger.V(logs.LogDebug).Info("creating clusteRoleBinding")
			return clusterRoleBindingRef, remoteClient.Create(ctx, clusterRoleBinding)
		}
		return nil, err
	}

	currentClusterRoleBinding.RoleRef = clusterRoleBinding.RoleRef
	currentClusterRoleBinding.Subjects = clusterRoleBinding.Subjects
	currentClusterRoleBinding.Labels = map[string]string{libsveltosv1beta1.RoleRequestLabel: roleRequestOKLabel}
	logger.V(logs.LogDebug).Info("updating clusteRoleBinding")
	return clusterRoleBindingRef, remoteClient.Update(ctx, currentClusterRoleBinding)
}

// collectContent collect policies contained in a ConfigMap/Secret.
// ConfigMap/Secret Data might have one or more keys. Each key might contain a single policy
// or multiple policies separated by '---'
// Returns an error if one occurred. Otherwise it returns a slice of *unstructured.Unstructured.
func collectContent(data map[string]string, logger logr.Logger) ([]*unstructured.Unstructured, error) {
	policies := make([]*unstructured.Unstructured, 0)

	for k := range data {
		elements := strings.Split(data[k], separator)
		for i := range elements {
			if elements[i] == "" {
				continue
			}

			policy, err := k8s_utils.GetUnstructured([]byte(elements[i]))
			if err != nil {
				logger.Error(err, fmt.Sprintf("failed to get policy from Data %.100s", elements[i]))
				return nil, err
			}

			if policy == nil {
				logger.Error(err, fmt.Sprintf("failed to get policy from Data %.100s", elements[i]))
				return nil, fmt.Errorf("failed to get policy from Data %.100s", elements[i])
			}

			policies = append(policies, policy)
		}
	}

	return policies, nil
}

// addAnnotation adds annotation to an object
func addAnnotation(obj metav1.Object, annotationKey, annotationValue string) {
	annotations := obj.GetAnnotations()
	if annotations == nil {
		annotations = make(map[string]string)
	}
	annotations[annotationKey] = annotationValue
	obj.SetAnnotations(annotations)
}

// addLabel adds label to an object
func addLabel(obj metav1.Object, labelKey, labelValue string) {
	labels := obj.GetLabels()
	if labels == nil {
		labels = make(map[string]string)
	}
	labels[labelKey] = labelValue
	obj.SetLabels(labels)
}

// updateResource creates or updates a resource in a CAPI Cluster.
// No action in DryRun mode.
func updateResource(ctx context.Context, dr dynamic.ResourceInterface,
	object *unstructured.Unstructured, logger logr.Logger) error {

	l := logger.WithValues("resourceNamespace", object.GetNamespace(),
		"resourceName", object.GetName(), "resourceGVK", object.GetObjectKind().GroupVersionKind())
	l.V(logs.LogDebug).Info("deploying policy")

	data, err := runtime.Encode(unstructured.UnstructuredJSONScheme, object)
	if err != nil {
		return err
	}

	forceConflict := true
	options := metav1.PatchOptions{
		FieldManager: "application/apply-patch",
		Force:        &forceConflict,
	}
	_, err = dr.Patch(ctx, object.GetName(), types.ApplyPatchType, data, options)
	return err
}

// isClusterRoleOrRole validates that resource being deployed is a ClusterRole/Role
func isClusterRoleOrRole(resource client.Object, logger logr.Logger) bool {
	logger = logger.WithValues("kind", resource.GetObjectKind(), "resource-namespace", resource.GetNamespace(),
		"resource-name", resource.GetName())

	if resource.GetObjectKind().GroupVersionKind().Group != rbacAPIGroup {
		logger.V(logs.LogInfo).Info("resource is not a ClusterRole/Role")
		return false
	}

	if resource.GetObjectKind().GroupVersionKind().Kind != clusterRoleKind &&
		resource.GetObjectKind().GroupVersionKind().Kind != roleKind {

		logger.V(logs.LogInfo).Info("resource is not a ClusterRole/Role")
		return false
	}

	return true
}

// getReferenceResourceNamespace returns the namespace to use for a referenced resource.
// If namespace is set on referencedResource, that namespace will be used.
// If namespace is not set, cluster namespace will be used
func getReferenceResourceNamespace(clusterNamespace, referencedResourceNamespace string) string {
	if referencedResourceNamespace != "" {
		return referencedResourceNamespace
	}

	return clusterNamespace
}
