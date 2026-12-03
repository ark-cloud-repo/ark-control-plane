package k8s

import (
	"context"
	"os"
	"strings"
	"time"

	coordinationv1 "k8s.io/api/coordination/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"
	"k8s.io/utils/ptr"
)

type K8sLease struct {
	client         kubernetes.Interface
	namespace      string
	name           string
	holderIdentity string
	leaseDuration  time.Duration
	retryInterval  time.Duration
	nowFn          func() time.Time
}

func NewK8sLease(
	client kubernetes.Interface,
	namespace, name, holderIdentity string,
	leaseDuration time.Duration,
) *K8sLease {
	if strings.TrimSpace(namespace) == "" {
		namespace = "ark-system"
	}
	if strings.TrimSpace(name) == "" {
		name = "ark-gitengine-lock"
	}
	if strings.TrimSpace(holderIdentity) == "" {
		host, err := os.Hostname()
		if err != nil || host == "" {
			holderIdentity = "ark-control-plane"
		} else {
			holderIdentity = host
		}
	}
	if leaseDuration <= 0 {
		leaseDuration = 15 * time.Second
	}
	return &K8sLease{
		client:         client,
		namespace:      namespace,
		name:           name,
		holderIdentity: holderIdentity,
		leaseDuration:  leaseDuration,
		retryInterval:  200 * time.Millisecond,
		nowFn:          func() time.Time { return time.Now().UTC() },
	}
}

func (l *K8sLease) Acquire(ctx context.Context) error {
	leases := l.client.CoordinationV1().Leases(l.namespace)
	durationSec := int32(l.leaseDuration.Seconds())
	if durationSec < 1 {
		durationSec = 1
	}

	for {
		if err := ctx.Err(); err != nil {
			return err
		}

		now := l.nowFn()
		existing, err := leases.Get(ctx, l.name, metav1.GetOptions{})
		if apierrors.IsNotFound(err) {
			lease := &coordinationv1.Lease{
				ObjectMeta: metav1.ObjectMeta{
					Name:      l.name,
					Namespace: l.namespace,
				},
				Spec: coordinationv1.LeaseSpec{
					HolderIdentity:       ptr.To(l.holderIdentity),
					LeaseDurationSeconds: ptr.To(durationSec),
					AcquireTime:          &metav1.MicroTime{Time: now},
					RenewTime:            &metav1.MicroTime{Time: now},
				},
			}
			_, createErr := leases.Create(ctx, lease, metav1.CreateOptions{})
			if createErr == nil {
				return nil
			}
			if !apierrors.IsAlreadyExists(createErr) {
				return createErr
			}
			if err := waitRetry(ctx, l.retryInterval); err != nil {
				return err
			}
			continue
		}
		if err != nil {
			return err
		}

		curHolder := ""
		if existing.Spec.HolderIdentity != nil {
			curHolder = *existing.Spec.HolderIdentity
		}
		if curHolder == "" || curHolder == l.holderIdentity || l.isExpired(existing, now) {
			updated := existing.DeepCopy()
			updated.Spec.HolderIdentity = ptr.To(l.holderIdentity)
			updated.Spec.LeaseDurationSeconds = ptr.To(durationSec)
			updated.Spec.RenewTime = &metav1.MicroTime{Time: now}
			if curHolder != l.holderIdentity {
				updated.Spec.AcquireTime = &metav1.MicroTime{Time: now}
				if curHolder != "" {
					var transitions int32
					if updated.Spec.LeaseTransitions != nil {
						transitions = *updated.Spec.LeaseTransitions
					}
					updated.Spec.LeaseTransitions = ptr.To(transitions + 1)
				}
			}
			_, updateErr := leases.Update(ctx, updated, metav1.UpdateOptions{})
			if updateErr == nil {
				return nil
			}
			if !apierrors.IsConflict(updateErr) && !apierrors.IsAlreadyExists(updateErr) {
				return updateErr
			}
		}

		if err := waitRetry(ctx, l.retryInterval); err != nil {
			return err
		}
	}
}

func (l *K8sLease) Release(ctx context.Context) error {
	leases := l.client.CoordinationV1().Leases(l.namespace)
	for i := 0; i < 3; i++ {
		existing, err := leases.Get(ctx, l.name, metav1.GetOptions{})
		if apierrors.IsNotFound(err) {
			return nil
		}
		if err != nil {
			return err
		}
		if existing.Spec.HolderIdentity == nil || *existing.Spec.HolderIdentity != l.holderIdentity {
			return nil
		}
		updated := existing.DeepCopy()
		updated.Spec.HolderIdentity = ptr.To("")
		_, err = leases.Update(ctx, updated, metav1.UpdateOptions{})
		if err == nil || apierrors.IsNotFound(err) {
			return nil
		}
		if !apierrors.IsConflict(err) {
			return err
		}
	}
	return nil
}

func (l *K8sLease) isExpired(lease *coordinationv1.Lease, now time.Time) bool {
	dur := l.leaseDuration
	if lease.Spec.LeaseDurationSeconds != nil && *lease.Spec.LeaseDurationSeconds > 0 {
		dur = time.Duration(*lease.Spec.LeaseDurationSeconds) * time.Second
	}
	var ref time.Time
	if lease.Spec.RenewTime != nil {
		ref = lease.Spec.RenewTime.Time
	} else if lease.Spec.AcquireTime != nil {
		ref = lease.Spec.AcquireTime.Time
	}
	if ref.IsZero() {
		return true
	}
	return !now.Before(ref.Add(dur))
}

func waitRetry(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}
