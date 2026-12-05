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

package controllers_test

import (
	"context"

	"github.com/go-logr/logr"
	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/klog/v2/textlogger"

	"github.com/projectsveltos/access-manager/controllers"
	"github.com/projectsveltos/access-manager/pkg/scope"
	libsveltosv1beta1 "github.com/projectsveltos/libsveltos/api/v1beta1"
	"github.com/projectsveltos/libsveltos/lib/deployer"
	fakedeployer "github.com/projectsveltos/libsveltos/lib/deployer/fake"
)

// removalDeployer wraps the fake deployer. The fake one reports a stored result as Deployed, even for a
// cleanup request. This one reports it as Removed, as the real deployer does.
type removalDeployer struct {
	deployer.DeployerInterface
}

func (d *removalDeployer) GetResult(ctx context.Context, clusterNamespace, clusterName, applicant, featureID string,
	clusterType libsveltosv1beta1.ClusterType, cleanup bool) deployer.Result {

	result := d.DeployerInterface.GetResult(ctx, clusterNamespace, clusterName, applicant, featureID,
		clusterType, cleanup)
	if cleanup && result.ResultStatus == deployer.Deployed {
		result.ResultStatus = deployer.Removed
	}
	return result
}

type resultStorer interface {
	StoreResult(clusterNamespace, clusterName, applicant, featureID string,
		clusterType libsveltosv1beta1.ClusterType, cleanup bool, err error)
}

var _ = Describe("RoleRequest for a cluster not matching anymore", func() {
	var (
		logger         logr.Logger
		fakeDep        resultStorer
		reconciler     *controllers.RoleRequestReconciler
		roleRequest    *libsveltosv1beta1.RoleRequest
		roleRequestScp *scope.RoleRequestScope
		sveltosCluster *libsveltosv1beta1.SveltosCluster
		clusterRef     *corev1.ObjectReference
		notMatching    []libsveltosv1beta1.ClusterInfo
	)

	BeforeEach(func() {
		logger = textlogger.NewLogger(textlogger.NewConfig(textlogger.Verbosity(1)))

		fake := fakedeployer.GetClient(context.TODO(), logger, testEnv.Client)
		Expect(fake.RegisterFeatureID(libsveltosv1beta1.FeatureRoleRequest)).To(Succeed())
		fakeDep = fake
		reconciler = getRoleRequestReconciler(testEnv.Client, &removalDeployer{DeployerInterface: fake})

		roleRequest = getRoleRequest(nil, nil, randomString(), randomString())
		roleRequestScp = getRoleRequestScope(testEnv.Client, logger, roleRequest)

		sveltosCluster = &libsveltosv1beta1.SveltosCluster{
			ObjectMeta: metav1.ObjectMeta{Namespace: randomString(), Name: randomString()},
		}
		prepareForTesting(sveltosCluster)

		clusterRef = &corev1.ObjectReference{
			Namespace: sveltosCluster.Namespace, Name: sveltosCluster.Name,
			APIVersion: libsveltosv1beta1.GroupVersion.String(), Kind: libsveltosv1beta1.SveltosClusterKind,
		}
		notMatching = []libsveltosv1beta1.ClusterInfo{
			{
				Cluster: *clusterRef,
				Status:  libsveltosv1beta1.SveltosStatusProvisioned,
				Hash:    []byte(randomString()),
			},
		}
		registerServiceAccountNamespace(roleRequest, sveltosCluster)
	})

	isRegistered := func() bool {
		registry, err := controllers.GetServiceAccountNamespaceRegistry(context.TODO(), testEnv.Client)
		Expect(err).To(BeNil())
		return controllers.IsServiceAccountNamespaceRegistered(registry, clusterRef, roleRequest)
	}

	It("splitClusterInfoByMatch separates matching from not matching clusters", func() {
		other := corev1.ObjectReference{
			Namespace: randomString(), Name: randomString(),
			APIVersion: libsveltosv1beta1.GroupVersion.String(), Kind: libsveltosv1beta1.SveltosClusterKind,
		}
		roleRequest.Status.MatchingClusterRefs = []corev1.ObjectReference{other}
		roleRequest.Status.ClusterInfo = []libsveltosv1beta1.ClusterInfo{
			{Cluster: *clusterRef}, {Cluster: other},
		}

		matching, notMatchingInfo := controllers.SplitClusterInfoByMatch(roleRequest)
		Expect(matching).To(HaveLen(1))
		Expect(matching[0].Cluster).To(Equal(other))
		Expect(notMatchingInfo).To(HaveLen(1))
		Expect(notMatchingInfo[0].Cluster).To(Equal(*clusterRef))
	})

	It("queues the removal, keeps the entry as Removing and keeps the registration until removal completes", func() {
		f := controllers.GetHandlersForFeature(libsveltosv1beta1.FeatureRoleRequest)

		removing, err := controllers.UndeployFromNotMatchingClusters(reconciler, context.TODO(), roleRequestScp,
			notMatching, f, logger)
		Expect(err).ToNot(BeNil())
		Expect(removing).To(HaveLen(1))
		Expect(removing[0].Cluster).To(Equal(*clusterRef))
		Expect(removing[0].Status).To(Equal(libsveltosv1beta1.SveltosStatusRemoving))
		Expect(removing[0].FailureMessage).ToNot(BeNil())
		Expect(removing[0].Hash).ToNot(BeEmpty())
		expectClusterInfoAccepted(&removing[0])

		Expect(isRegistered()).To(BeTrue())
	})

	It("drops the entry and releases the registration once the removal completed", func() {
		f := controllers.GetHandlersForFeature(libsveltosv1beta1.FeatureRoleRequest)

		fakeDep.StoreResult(clusterRef.Namespace, clusterRef.Name, roleRequest.Name, libsveltosv1beta1.FeatureRoleRequest,
			libsveltosv1beta1.ClusterTypeSveltos, true, nil)

		removing, err := controllers.UndeployFromNotMatchingClusters(reconciler, context.TODO(), roleRequestScp,
			notMatching, f, logger)
		Expect(err).To(BeNil())
		Expect(removing).To(BeEmpty())

		Expect(isRegistered()).To(BeFalse())
	})

	It("does not remove from a paused cluster and keeps the entry", func() {
		currentCluster := &libsveltosv1beta1.SveltosCluster{}
		Expect(testEnv.Get(context.TODO(),
			types.NamespacedName{Namespace: sveltosCluster.Namespace, Name: sveltosCluster.Name},
			currentCluster)).To(Succeed())
		currentCluster.Spec.Paused = true
		Expect(testEnv.Update(context.TODO(), currentCluster)).To(Succeed())
		Eventually(func() bool {
			c := &libsveltosv1beta1.SveltosCluster{}
			err := testEnv.Get(context.TODO(),
				types.NamespacedName{Namespace: sveltosCluster.Namespace, Name: sveltosCluster.Name}, c)
			return err == nil && c.Spec.Paused
		}, timeout, pollingInterval).Should(BeTrue())

		f := controllers.GetHandlersForFeature(libsveltosv1beta1.FeatureRoleRequest)
		fakeDep.StoreResult(clusterRef.Namespace, clusterRef.Name, roleRequest.Name, libsveltosv1beta1.FeatureRoleRequest,
			libsveltosv1beta1.ClusterTypeSveltos, true, nil)

		removing, err := controllers.UndeployFromNotMatchingClusters(reconciler, context.TODO(), roleRequestScp,
			notMatching, f, logger)
		Expect(err).ToNot(BeNil())
		Expect(removing).To(HaveLen(1))
		Expect(removing[0].Status).To(Equal(libsveltosv1beta1.SveltosStatusRemoving))
		Expect(*removing[0].FailureMessage).To(ContainSubstring("paused"))

		Expect(isRegistered()).To(BeTrue())
	})

	It("drops the entry and releases the registration when the cluster does not exist anymore", func() {
		gone := corev1.ObjectReference{
			Namespace: sveltosCluster.Namespace, Name: randomString(),
			APIVersion: libsveltosv1beta1.GroupVersion.String(), Kind: libsveltosv1beta1.SveltosClusterKind,
		}
		goneCluster := &libsveltosv1beta1.SveltosCluster{
			ObjectMeta: metav1.ObjectMeta{Namespace: gone.Namespace, Name: gone.Name},
		}
		registerServiceAccountNamespace(roleRequest, goneCluster)

		f := controllers.GetHandlersForFeature(libsveltosv1beta1.FeatureRoleRequest)
		removing, err := controllers.UndeployFromNotMatchingClusters(reconciler, context.TODO(), roleRequestScp,
			[]libsveltosv1beta1.ClusterInfo{{Cluster: gone, Status: libsveltosv1beta1.SveltosStatusProvisioned}},
			f, logger)
		Expect(err).To(BeNil())
		Expect(removing).To(BeEmpty())

		registry, err := controllers.GetServiceAccountNamespaceRegistry(context.TODO(), testEnv.Client)
		Expect(err).To(BeNil())
		Expect(controllers.IsServiceAccountNamespaceRegistered(registry, &gone, roleRequest)).To(BeFalse())
	})
})
