package storageadmin

import "errors"

var (
	ErrPoolTombstoned              = errors.New("POOL_NAME_TOMBSTONED")
	ErrPoolHasOrphanPVCs           = errors.New("POOL_NAME_HAS_ORPHAN_PVCS")
	ErrProtectedSystemPool         = errors.New("PROTECTED_SYSTEM_POOL")
	ErrCannotDeleteDefaultPool     = errors.New("CANNOT_DELETE_DEFAULT_POOL")
	ErrPoolHasActivePVCs           = errors.New("POOL_HAS_ACTIVE_PVCS")
	ErrPoolNotFound                = errors.New("POOL_NOT_FOUND")
	ErrPoolAlreadyExists           = errors.New("POOL_ALREADY_EXISTS")
	ErrBackendNotFound             = errors.New("BACKEND_NOT_FOUND")
	ErrBackendNotReady             = errors.New("BACKEND_NOT_READY")
	ErrBackendHasActivePools       = errors.New("BACKEND_HAS_ACTIVE_POOLS")
	ErrBackendHasActivePVCs        = errors.New("BACKEND_HAS_ACTIVE_PVCS")
	ErrBackendHasClaimedDisks      = errors.New("BACKEND_HAS_CLAIMED_DISKS")
	ErrHelmReleaseNotArkManaged    = errors.New("HELM_RELEASE_NOT_ARK_MANAGED")
	ErrHelmReleaseStateAmbiguous   = errors.New("HELM_RELEASE_STATE_AMBIGUOUS")
	ErrDiskOSProtected             = errors.New("DISK_OS_PROTECTED")
	ErrDiskAlreadyClaimed          = errors.New("DISK_ALREADY_CLAIMED")
	ErrDiskVerificationUnavailable = errors.New("DISK_VERIFICATION_UNAVAILABLE")
	ErrDiskIdentityChanged         = errors.New("DISK_IDENTITY_CHANGED")
	ErrTalosPatchFailed            = errors.New("TALOS_PATCH_FAILED")
	ErrPermissionDenied            = errors.New("PERMISSION_DENIED")
	ErrInvalidStorageArg           = errors.New("INVALID_STORAGE_ARGUMENT")
)
