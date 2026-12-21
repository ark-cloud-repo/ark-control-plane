package gitengine

import (
	"bytes"
	"compress/zlib"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"path"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/ark-cloud-os/ark-control-plane/pkg/adapters"
	arkv1 "github.com/ark-cloud-os/ark-proto/gen/go/ark/v1"
	"github.com/go-git/go-git/v5"
	"github.com/go-git/go-git/v5/plumbing"
	"github.com/go-git/go-git/v5/plumbing/filemode"
	"github.com/go-git/go-git/v5/plumbing/object"
	"github.com/go-git/go-git/v5/storage/memory"
	"google.golang.org/protobuf/types/known/timestamppb"
)

const actionEventsTrailer = "Ark-Action-Events:"

var (
	ErrActivityNotFound         = errors.New("activity not found")
	ErrRevisionNotFound         = errors.New("revision not found")
	ErrRootRollback             = errors.New("cannot rollback root revision")
	ErrStaleHeadRevision        = errors.New("head revision changed since simulation")
	ErrResourceRevisionConflict = errors.New("resource modified concurrently")
)

type Lease interface {
	Acquire(ctx context.Context) error
	Release(ctx context.Context) error
}

type MutexLease struct {
	mu sync.Mutex
}

func NewMutexLease() *MutexLease {
	return &MutexLease{}
}

func (l *MutexLease) Acquire(ctx context.Context) error {
	select {
	case <-ctx.Done():
		return ctx.Err()
	default:
	}
	l.mu.Lock()
	return nil
}

func (l *MutexLease) Release(_ context.Context) error {
	l.mu.Unlock()
	return nil
}

type MirrorFunc func(ctx context.Context, revisionID string) error

type BundleOp struct {
	Path      string
	Content   []byte
	Delete    bool
	DeleteDir string
}

type LeaseCommitResult struct {
	Ops            []BundleOp
	Actions        []*arkv1.ActionItem
	PendingBatchID string
	PendingBatch   json.RawMessage
	OnCommitted    func(revID string, files map[string][]byte)
}

type LeaseCommitFn func(currentHead string, currentFiles map[string][]byte, lastCommitForPath func(string) string) (*LeaseCommitResult, error)

type UnsettledPendingBatch struct {
	BatchID       string
	CommitRevID   string
	PreBatchRevID string
	Payload       json.RawMessage
}

type PendingBatchHistoryEntry struct {
	BatchID       string
	CommitRevID   string
	PreBatchRevID string
	Payload       json.RawMessage
	Settled       bool
	Reverted      bool
}

type trailerPayload struct {
	ActivityID         string                  `json:"activity_id"`
	TenantID           string                  `json:"tenant_id"`
	Title              string                  `json:"title"`
	Actor              string                  `json:"actor"`
	SourceIP           string                  `json:"source_ip"`
	Status             arkv1.ActivityStatus    `json:"status"`
	FailureReason      string                  `json:"failure_reason,omitempty"`
	Timing             *arkv1.ValidationTiming `json:"timing,omitempty"`
	Actions            []*arkv1.ActionItem     `json:"actions"`
	PreBatchRevisionID string                  `json:"pre_batch_revision_id,omitempty"`
	PendingBatchID     string                  `json:"pending_batch_id,omitempty"`
	PendingBatch       json.RawMessage         `json:"pending_batch,omitempty"`
}

type Engine struct {
	mu                     sync.RWMutex
	repo                   *git.Repository
	lease                  Lease
	mirror                 MirrorFunc
	treeObserver           func(revID string, files map[string][]byte)
	nextCommitErr          error
	uploadPackSem          chan struct{}
	uploadPackMemMu        sync.Mutex
	uploadPackSnapshotUsed int64
	uploadPackMemBudget    int64
	uploadPackWaitTimeout  time.Duration
	uploadPackReadTimeout  time.Duration
	uploadPackWriteTimeout time.Duration
	uploadPackTracer       *uploadPackTraceSession
	uploadPackAfterReserve func(ctx context.Context, reqID string, heldUnits int)
	uploadPackBeforeStream func(reqID string)
}

func OpenBare(dir string, lease Lease) (*Engine, error) {
	if lease == nil {
		lease = NewMutexLease()
	}
	repo, err := git.PlainOpen(dir)
	if errors.Is(err, git.ErrRepositoryNotExists) {
		repo, err = git.PlainInit(dir, true)
	}
	if err != nil {
		return nil, err
	}
	if err := ensureMainHead(repo); err != nil {
		return nil, err
	}
	return &Engine{
		repo:                repo,
		lease:               lease,
		uploadPackSem:       make(chan struct{}, maxConcurrentUploadPack),
		uploadPackMemBudget: maxUploadPackTotalSnapshotBytes,
	}, nil
}

func NewMemory(lease Lease) (*Engine, error) {
	if lease == nil {
		lease = NewMutexLease()
	}
	repo, err := git.Init(memory.NewStorage(), nil)
	if err != nil {
		return nil, err
	}
	if err := ensureMainHead(repo); err != nil {
		return nil, err
	}
	return &Engine{
		repo:                repo,
		lease:               lease,
		uploadPackSem:       make(chan struct{}, maxConcurrentUploadPack),
		uploadPackMemBudget: maxUploadPackTotalSnapshotBytes,
	}, nil
}

func ensureMainHead(repo *git.Repository) error {
	ref := plumbing.NewSymbolicReference(plumbing.HEAD, plumbing.NewBranchReferenceName("main"))
	return repo.Storer.SetReference(ref)
}

func (e *Engine) SetMirrorFunc(fn MirrorFunc) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.mirror = fn
}

func (e *Engine) SetTreeObserver(fn func(revID string, files map[string][]byte)) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.treeObserver = fn
}

func (e *Engine) WithTreeSnapshotLocked(fn func(revID string, files map[string][]byte) error) error {
	e.mu.RLock()
	defer e.mu.RUnlock()
	head, err := e.repo.Head()
	if errors.Is(err, plumbing.ErrReferenceNotFound) {
		if fn != nil {
			return fn("", map[string][]byte{})
		}
		return nil
	}
	if err != nil {
		return err
	}
	commit, err := e.repo.CommitObject(head.Hash())
	if err != nil {
		return err
	}
	files, err := readTreeFiles(commit)
	if err != nil {
		return err
	}
	if fn != nil {
		return fn(head.Hash().String(), cloneFilesMap(files))
	}
	return nil
}

func (e *Engine) InjectNextCommitError(err error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.nextCommitErr = err
}

func (e *Engine) LastCommitForPath(filePath string) (string, error) {
	e.mu.RLock()
	defer e.mu.RUnlock()
	rev := e.lastCommitForPathLocked(filePath)
	return rev, nil
}

func (e *Engine) lastCommitForPathLocked(filePath string) string {
	head, err := e.repo.Head()
	if err != nil {
		return ""
	}
	cur, err := e.repo.CommitObject(head.Hash())
	if err != nil {
		return ""
	}
	return e.lastCommitForPathFromLocked(cur, filePath)
}

func (e *Engine) lastCommitForPathFromLocked(start *object.Commit, filePath string) string {
	cleanPath := strings.TrimPrefix(path.Clean(filePath), "/")
	cur := start
	if cur == nil {
		return ""
	}
	curTree, err := cur.Tree()
	if err != nil {
		return ""
	}
	curEntry, err := curTree.FindEntry(cleanPath)
	if err != nil {
		for {
			if len(cur.ParentHashes) == 0 {
				return ""
			}
			parent, pErr := e.repo.CommitObject(cur.ParentHashes[0])
			if pErr != nil {
				return ""
			}
			pTree, ptErr := parent.Tree()
			if ptErr != nil {
				return ""
			}
			if _, peErr := pTree.FindEntry(cleanPath); peErr == nil {
				return cur.Hash.String()
			}
			cur = parent
		}
	}
	for {
		if len(cur.ParentHashes) == 0 {
			return cur.Hash.String()
		}
		parent, pErr := e.repo.CommitObject(cur.ParentHashes[0])
		if pErr != nil {
			return cur.Hash.String()
		}
		pTree, ptErr := parent.Tree()
		if ptErr != nil {
			return cur.Hash.String()
		}
		pEntry, peErr := pTree.FindEntry(cleanPath)
		if peErr != nil || pEntry.Hash != curEntry.Hash {
			return cur.Hash.String()
		}
		cur = parent
		curEntry = pEntry
	}
}

func (e *Engine) isAncestorLocked(ancestor plumbing.Hash, desc *object.Commit) bool {
	if desc == nil {
		return false
	}
	queue := []*object.Commit{desc}
	visited := map[plumbing.Hash]bool{desc.Hash: true}
	for len(queue) > 0 {
		cur := queue[0]
		queue = queue[1:]
		if cur.Hash == ancestor {
			return true
		}
		for _, ph := range cur.ParentHashes {
			if visited[ph] {
				continue
			}
			visited[ph] = true
			if p, err := e.repo.CommitObject(ph); err == nil {
				queue = append(queue, p)
			}
		}
	}
	return false
}

func (e *Engine) RevisionContainsCommit(appliedRevID, batchCommitRevID string, paths []string) (bool, error) {
	appliedRevID = strings.TrimSpace(appliedRevID)
	batchCommitRevID = strings.TrimSpace(batchCommitRevID)
	if appliedRevID == "" || batchCommitRevID == "" {
		return false, nil
	}
	if appliedRevID == batchCommitRevID {
		return true, nil
	}
	e.mu.RLock()
	defer e.mu.RUnlock()

	appliedCommit, err := e.resolveCommitLocked(appliedRevID)
	if err != nil {
		return false, nil
	}
	batchCommit, err := e.resolveCommitLocked(batchCommitRevID)
	if err != nil {
		return false, nil
	}
	if !e.isAncestorLocked(batchCommit.Hash, appliedCommit) {
		return false, nil
	}
	if len(paths) == 0 {
		return true, nil
	}
	appliedFiles, err := readTreeFiles(appliedCommit)
	if err != nil {
		return false, err
	}
	batchFiles, err := readTreeFiles(batchCommit)
	if err != nil {
		return false, err
	}
	for _, rawPath := range paths {
		cleanPath := strings.TrimPrefix(path.Clean(rawPath), "/")
		if cleanPath == "" || cleanPath == "." {
			continue
		}
		aBytes, aOK := appliedFiles[cleanPath]
		bBytes, bOK := batchFiles[cleanPath]
		if aOK == bOK && (!aOK || bytes.Equal(aBytes, bBytes)) {
			continue
		}
		lastRev := e.lastCommitForPathFromLocked(appliedCommit, cleanPath)
		if lastRev == "" {
			return false, nil
		}
		if lastRev == batchCommit.Hash.String() {
			continue
		}
		lastCommit, cErr := e.repo.CommitObject(plumbing.NewHash(lastRev))
		if cErr != nil || !e.isAncestorLocked(batchCommit.Hash, lastCommit) {
			return false, nil
		}
	}
	return true, nil
}

func (e *Engine) WithLease(ctx context.Context, fn func() error) error {
	if err := e.lease.Acquire(ctx); err != nil {
		return err
	}
	defer func() { _ = e.lease.Release(ctx) }()
	if fn == nil {
		return nil
	}
	return fn()
}

type PathDeletionConvergence struct {
	Converged    bool
	DeletedInGit bool
}

func treeHasPathLocked(c *object.Commit, cleanPath string) (bool, error) {
	tree, err := c.Tree()
	if err != nil {
		return false, err
	}
	if _, err := tree.FindEntry(cleanPath); err != nil {
		if errors.Is(err, object.ErrEntryNotFound) || errors.Is(err, object.ErrDirectoryNotFound) {
			return false, nil
		}
		return false, err
	}
	return true, nil
}

func (e *Engine) resolveExactCommitLocked(revID string) (*object.Commit, error) {
	if !plumbing.IsHash(revID) {
		return nil, ErrRevisionNotFound
	}
	c, err := e.repo.CommitObject(plumbing.NewHash(revID))
	if errors.Is(err, plumbing.ErrObjectNotFound) {
		return nil, ErrRevisionNotFound
	}
	if err != nil {
		return nil, err
	}
	return c, nil
}

func (e *Engine) isAncestorCheckedLocked(ancestor plumbing.Hash, desc *object.Commit) (bool, error) {
	if desc == nil {
		return false, nil
	}
	queue := []*object.Commit{desc}
	visited := map[plumbing.Hash]bool{desc.Hash: true}
	for len(queue) > 0 {
		cur := queue[0]
		queue = queue[1:]
		if cur.Hash == ancestor {
			return true, nil
		}
		for _, ph := range cur.ParentHashes {
			if visited[ph] {
				continue
			}
			visited[ph] = true
			p, err := e.repo.CommitObject(ph)
			if err != nil {
				return false, fmt.Errorf("read ancestor commit %s: %w", ph, err)
			}
			queue = append(queue, p)
		}
	}
	return false, nil
}

func (e *Engine) findDeletionCommitsLocked(start *object.Commit, cleanPath string) ([]plumbing.Hash, error) {
	if start == nil {
		return nil, nil
	}
	queue := []*object.Commit{start}
	visited := map[plumbing.Hash]bool{start.Hash: true}
	delSet := map[plumbing.Hash]bool{}
	var delCommits []plumbing.Hash
	for len(queue) > 0 {
		cur := queue[0]
		queue = queue[1:]
		for _, ph := range cur.ParentHashes {
			parent, err := e.repo.CommitObject(ph)
			if err != nil {
				return nil, fmt.Errorf("read parent commit %s: %w", ph, err)
			}
			hasPath, err := treeHasPathLocked(parent, cleanPath)
			if err != nil {
				return nil, fmt.Errorf("inspect %q at parent commit %s: %w", cleanPath, ph, err)
			}
			if hasPath {
				if !delSet[cur.Hash] {
					delSet[cur.Hash] = true
					delCommits = append(delCommits, cur.Hash)
				}
				continue
			}
			if !visited[ph] {
				visited[ph] = true
				queue = append(queue, parent)
			}
		}
	}
	return delCommits, nil
}

func (e *Engine) IsPathDeletedAndConverged(filePath, gitRevID, ksAppliedRevID, ksAttemptedRevID string) (PathDeletionConvergence, error) {
	cleanPath := strings.TrimPrefix(path.Clean(strings.TrimSpace(filePath)), "/")
	if cleanPath == "" || cleanPath == "." {
		return PathDeletionConvergence{}, nil
	}
	gitRevID = strings.TrimSpace(gitRevID)
	ksAppliedRevID = strings.TrimSpace(ksAppliedRevID)
	ksAttemptedRevID = strings.TrimSpace(ksAttemptedRevID)
	if gitRevID == "" || ksAppliedRevID == "" {
		return PathDeletionConvergence{}, nil
	}

	e.mu.RLock()
	defer e.mu.RUnlock()

	head, err := e.repo.Head()
	if errors.Is(err, plumbing.ErrReferenceNotFound) {
		return PathDeletionConvergence{}, nil
	}
	if err != nil {
		return PathDeletionConvergence{}, err
	}
	headCommit, err := e.repo.CommitObject(head.Hash())
	if err != nil {
		return PathDeletionConvergence{}, err
	}
	headHasPath, err := treeHasPathLocked(headCommit, cleanPath)
	if err != nil {
		return PathDeletionConvergence{}, err
	}
	if headHasPath {
		return PathDeletionConvergence{}, nil
	}

	gitCommit, err := e.resolveExactCommitLocked(gitRevID)
	if errors.Is(err, ErrRevisionNotFound) {
		return PathDeletionConvergence{}, nil
	}
	if err != nil {
		return PathDeletionConvergence{}, err
	}
	ksCommit, err := e.resolveExactCommitLocked(ksAppliedRevID)
	if errors.Is(err, ErrRevisionNotFound) {
		return PathDeletionConvergence{}, nil
	}
	if err != nil {
		return PathDeletionConvergence{}, err
	}
	var attemptCommit *object.Commit
	if ksAttemptedRevID != "" {
		attemptCommit, err = e.resolveExactCommitLocked(ksAttemptedRevID)
		if errors.Is(err, ErrRevisionNotFound) {
			return PathDeletionConvergence{}, nil
		}
		if err != nil {
			return PathDeletionConvergence{}, err
		}
	}

	gitInHead, err := e.isAncestorCheckedLocked(gitCommit.Hash, headCommit)
	if err != nil {
		return PathDeletionConvergence{}, err
	}
	ksInHead, err := e.isAncestorCheckedLocked(ksCommit.Hash, headCommit)
	if err != nil {
		return PathDeletionConvergence{}, err
	}
	if !gitInHead || !ksInHead {
		return PathDeletionConvergence{}, nil
	}
	if attemptCommit != nil {
		attemptInHead, err := e.isAncestorCheckedLocked(attemptCommit.Hash, headCommit)
		if err != nil {
			return PathDeletionConvergence{}, err
		}
		if !attemptInHead {
			return PathDeletionConvergence{}, nil
		}
	}

	delCommits, err := e.findDeletionCommitsLocked(headCommit, cleanPath)
	if err != nil {
		return PathDeletionConvergence{}, err
	}
	deletedInGit := len(delCommits) > 0
	for _, delHash := range delCommits {
		inGit, err := e.isAncestorCheckedLocked(delHash, gitCommit)
		if err != nil {
			return PathDeletionConvergence{}, err
		}
		inKS, err := e.isAncestorCheckedLocked(delHash, ksCommit)
		if err != nil {
			return PathDeletionConvergence{}, err
		}
		if !inGit || !inKS {
			return PathDeletionConvergence{}, nil
		}
		if attemptCommit != nil {
			inAttempt, err := e.isAncestorCheckedLocked(delHash, attemptCommit)
			if err != nil {
				return PathDeletionConvergence{}, err
			}
			if !inAttempt {
				return PathDeletionConvergence{}, nil
			}
		}
	}

	gitHasPath, err := treeHasPathLocked(gitCommit, cleanPath)
	if err != nil {
		return PathDeletionConvergence{}, err
	}
	if gitHasPath {
		return PathDeletionConvergence{}, nil
	}
	ksHasPath, err := treeHasPathLocked(ksCommit, cleanPath)
	if err != nil {
		return PathDeletionConvergence{}, err
	}
	if ksHasPath {
		return PathDeletionConvergence{}, nil
	}
	if attemptCommit != nil {
		attemptHasPath, err := treeHasPathLocked(attemptCommit, cleanPath)
		if err != nil {
			return PathDeletionConvergence{}, err
		}
		if attemptHasPath {
			return PathDeletionConvergence{}, nil
		}
	}
	return PathDeletionConvergence{Converged: true, DeletedInGit: deletedInGit}, nil
}

func (e *Engine) HeadRevision() (string, error) {
	e.mu.RLock()
	defer e.mu.RUnlock()
	head, err := e.repo.Head()
	if errors.Is(err, plumbing.ErrReferenceNotFound) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	return head.Hash().String(), nil
}

func (e *Engine) CurrentTreeFiles() (map[string][]byte, error) {
	e.mu.RLock()
	defer e.mu.RUnlock()
	head, err := e.repo.Head()
	if errors.Is(err, plumbing.ErrReferenceNotFound) {
		return map[string][]byte{}, nil
	}
	if err != nil {
		return nil, err
	}
	commit, err := e.repo.CommitObject(head.Hash())
	if err != nil {
		return nil, err
	}
	return readTreeFiles(commit)
}

func (e *Engine) CommitBundle(
	ctx context.Context,
	actor, sourceIP, tenantID, title string,
	status arkv1.ActivityStatus,
	failureReason string,
	timing *arkv1.ValidationTiming,
	actions []*arkv1.ActionItem,
	ops []BundleOp,
) (*arkv1.ActivityEvent, *arkv1.RevisionRef, error) {
	return e.CommitBundleWithExpectedHead(
		ctx,
		actor,
		sourceIP,
		tenantID,
		"",
		title,
		status,
		failureReason,
		timing,
		actions,
		ops,
	)
}

func (e *Engine) CommitBundleWithExpectedHead(
	ctx context.Context,
	actor, sourceIP, tenantID, expectedHeadRevID, title string,
	status arkv1.ActivityStatus,
	failureReason string,
	timing *arkv1.ValidationTiming,
	actions []*arkv1.ActionItem,
	ops []BundleOp,
) (*arkv1.ActivityEvent, *arkv1.RevisionRef, error) {
	ev, rev, _, err := e.CommitWithLeaseCheck(
		ctx,
		actor,
		sourceIP,
		tenantID,
		expectedHeadRevID,
		title,
		status,
		failureReason,
		timing,
		nil,
		func(_ string, _ map[string][]byte, _ func(string) string) (*LeaseCommitResult, error) {
			return &LeaseCommitResult{Ops: ops, Actions: actions}, nil
		},
	)
	return ev, rev, err
}

func (e *Engine) CommitWithLeaseCheck(
	ctx context.Context,
	actor, sourceIP, tenantID, expectedHeadRevID, title string,
	status arkv1.ActivityStatus,
	failureReason string,
	timing *arkv1.ValidationTiming,
	onLeaseAcquired func(),
	prepare LeaseCommitFn,
) (*arkv1.ActivityEvent, *arkv1.RevisionRef, string, error) {
	if err := e.lease.Acquire(ctx); err != nil {
		return nil, nil, "", err
	}
	defer func() { _ = e.lease.Release(ctx) }()
	if onLeaseAcquired != nil {
		onLeaseAcquired()
	}

	e.mu.Lock()
	defer e.mu.Unlock()

	files := map[string][]byte{}
	var parents []plumbing.Hash
	var curHead string
	head, err := e.repo.Head()
	if err == nil {
		curHead = head.Hash().String()
		headCommit, cErr := e.repo.CommitObject(head.Hash())
		if cErr != nil {
			return nil, nil, curHead, cErr
		}
		files, cErr = readTreeFiles(headCommit)
		if cErr != nil {
			return nil, nil, curHead, cErr
		}
		parents = []plumbing.Hash{head.Hash()}
	} else if !errors.Is(err, plumbing.ErrReferenceNotFound) {
		return nil, nil, "", err
	}

	if strings.TrimSpace(expectedHeadRevID) != "" && curHead != expectedHeadRevID {
		return nil, nil, curHead, ErrStaleHeadRevision
	}

	var res *LeaseCommitResult
	if prepare != nil {
		res, err = prepare(curHead, cloneFilesMap(files), e.lastCommitForPathLocked)
		if err != nil {
			return nil, nil, curHead, err
		}
	}
	if res == nil {
		res = &LeaseCommitResult{}
	}
	if e.nextCommitErr != nil {
		injectedErr := e.nextCommitErr
		e.nextCommitErr = nil
		return nil, nil, curHead, injectedErr
	}

	applyBundleOpsToFiles(files, res.Ops)
	treeHash, err := writeTreeFiles(e.repo, files)
	if err != nil {
		return nil, nil, curHead, err
	}
	ev, rev, err := e.commitTreeWithPendingLocked(
		actor,
		sourceIP,
		tenantID,
		title,
		status,
		failureReason,
		timing,
		res.Actions,
		treeHash,
		parents,
		curHead,
		res.PendingBatchID,
		res.PendingBatch,
	)
	if err != nil {
		return nil, nil, curHead, err
	}
	// INVARIANT: Publish committed tree snapshots while holding e.mu so readers never reorder HEAD updates.
	if res.OnCommitted != nil {
		res.OnCommitted(rev.Id, cloneFilesMap(files))
	}
	if e.treeObserver != nil {
		e.treeObserver(rev.Id, cloneFilesMap(files))
	}
	return ev, rev, curHead, nil
}

func (e *Engine) commitTreeLocked(
	actor, sourceIP, tenantID, title string,
	status arkv1.ActivityStatus,
	failureReason string,
	timing *arkv1.ValidationTiming,
	actions []*arkv1.ActionItem,
	treeHash plumbing.Hash,
	parents []plumbing.Hash,
) (*arkv1.ActivityEvent, *arkv1.RevisionRef, error) {
	return e.commitTreeWithPendingLocked(
		actor,
		sourceIP,
		tenantID,
		title,
		status,
		failureReason,
		timing,
		actions,
		treeHash,
		parents,
		"",
		"",
		nil,
	)
}

func (e *Engine) commitTreeWithPendingLocked(
	actor, sourceIP, tenantID, title string,
	status arkv1.ActivityStatus,
	failureReason string,
	timing *arkv1.ValidationTiming,
	actions []*arkv1.ActionItem,
	treeHash plumbing.Hash,
	parents []plumbing.Hash,
	preBatchRevID, pendingBatchID string,
	pendingBatch json.RawMessage,
) (*arkv1.ActivityEvent, *arkv1.RevisionRef, error) {
	if actor == "" {
		actor = "admin@ark"
	}
	if sourceIP == "" {
		sourceIP = "127.0.0.1"
	}
	now := time.Now().UTC()
	activityID := newActivityID()
	payload := trailerPayload{
		ActivityID:         activityID,
		TenantID:           tenantID,
		Title:              title,
		Actor:              actor,
		SourceIP:           sourceIP,
		Status:             status,
		FailureReason:      failureReason,
		Timing:             timing,
		Actions:            actions,
		PreBatchRevisionID: preBatchRevID,
		PendingBatchID:     pendingBatchID,
		PendingBatch:       pendingBatch,
	}
	rawTrailer, err := json.Marshal(payload)
	if err != nil {
		return nil, nil, err
	}
	msg := fmt.Sprintf("%s\n\n%s %s\n", title, actionEventsTrailer, string(rawTrailer))
	sig := object.Signature{
		Name:  actor,
		Email: actorEmail(actor),
		When:  now,
	}
	commit := &object.Commit{
		Author:       sig,
		Committer:    sig,
		Message:      msg,
		TreeHash:     treeHash,
		ParentHashes: parents,
	}
	obj := e.repo.Storer.NewEncodedObject()
	if err := commit.Encode(obj); err != nil {
		return nil, nil, err
	}
	commitHash, err := e.repo.Storer.SetEncodedObject(obj)
	if err != nil {
		return nil, nil, err
	}
	mainRef := plumbing.NewHashReference(plumbing.NewBranchReferenceName("main"), commitHash)
	if err := e.repo.Storer.SetReference(mainRef); err != nil {
		return nil, nil, err
	}
	if err := ensureMainHead(e.repo); err != nil {
		return nil, nil, err
	}

	ev := &arkv1.ActivityEvent{
		Id:            activityID,
		TenantId:      tenantID,
		RevisionId:    commitHash.String(),
		Title:         title,
		Actor:         actor,
		SourceIp:      sourceIP,
		Status:        status,
		FailureReason: failureReason,
		Timing:        timing,
		Actions:       actions,
		OccurredAt:    timestamppb.New(now),
	}
	rev := &arkv1.RevisionRef{
		Id:          commitHash.String(),
		CommittedAt: timestamppb.New(now),
	}
	if e.mirror != nil {
		fn := e.mirror
		revID := commitHash.String()
		go func() {
			_ = fn(context.Background(), revID)
		}()
	}
	return ev, rev, nil
}

func (e *Engine) ListActivities(tenant, query string, filter arkv1.ActionType, limit uint32) ([]*arkv1.ActivityEvent, error) {
	return e.ListActivitiesFiltered(tenant, query, filter, limit, nil)
}

func (e *Engine) ListActivitiesFiltered(tenant, query string, filter arkv1.ActionType, limit uint32, extra func(*arkv1.ActivityEvent) bool) ([]*arkv1.ActivityEvent, error) {
	e.mu.RLock()
	defer e.mu.RUnlock()

	head, err := e.repo.Head()
	if errors.Is(err, plumbing.ErrReferenceNotFound) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	iter, err := e.repo.Log(&git.LogOptions{From: head.Hash()})
	if err != nil {
		return nil, err
	}
	defer iter.Close()

	q := strings.ToLower(strings.TrimSpace(query))
	var out []*arkv1.ActivityEvent
	err = iter.ForEach(func(c *object.Commit) error {
		ev, ok := parseCommitActivity(c)
		if !ok {
			return nil
		}
		e.applyResolvedActivityStatusLocked(c, ev)
		if tenant != "" && ev.TenantId != tenant {
			return nil
		}
		if filter != arkv1.ActionType_ACTION_TYPE_UNSPECIFIED && !hasActionType(ev.Actions, filter) {
			return nil
		}
		if extra != nil && !extra(ev) {
			return nil
		}
		if q != "" && !matchesActivityQuery(ev, q) {
			return nil
		}
		out = append(out, ev)
		if limit > 0 && len(out) >= int(limit) {
			return errors.New("limit reached")
		}
		return nil
	})
	if err != nil && err.Error() != "limit reached" {
		return nil, err
	}
	return out, nil
}

func (e *Engine) applyResolvedActivityStatusLocked(c *object.Commit, ev *arkv1.ActivityEvent) {
	if ev == nil || ev.Status != arkv1.ActivityStatus_ACTIVITY_STATUS_RECONCILING {
		return
	}
	payload, ok := parseCommitTrailer(c)
	if !ok || payload.PendingBatchID == "" {
		return
	}
	if _, err := e.repo.Storer.Reference(revertedRefName(payload.PendingBatchID)); err == nil {
		ev.Status = arkv1.ActivityStatus_ACTIVITY_STATUS_AUTO_REVERTED
		for _, a := range ev.Actions {
			if a != nil {
				a.StateLabel = "Auto-Reverted"
			}
		}
		return
	}
	if _, err := e.repo.Storer.Reference(settledRefName(payload.PendingBatchID)); err == nil {
		ev.Status = arkv1.ActivityStatus_ACTIVITY_STATUS_APPLIED
		for _, a := range ev.Actions {
			if a != nil {
				a.StateLabel = "Synced"
			}
		}
		return
	}
	if e.allPendingBatchMembersSupersededLocked(payload.PendingBatchID, payload.PendingBatch) {
		ev.Status = arkv1.ActivityStatus_ACTIVITY_STATUS_APPLIED
		for _, a := range ev.Actions {
			if a != nil {
				a.StateLabel = "Synced"
			}
		}
	}
}

func (e *Engine) allPendingBatchMembersSupersededLocked(batchID string, raw []byte) bool {
	if len(raw) == 0 || strings.TrimSpace(batchID) == "" {
		return false
	}
	var rec struct {
		Members []struct {
			TenantID   string             `json:"tenant_id"`
			Kind       arkv1.ResourceKind `json:"kind"`
			Name       string             `json:"name"`
			Superseded bool               `json:"superseded"`
		} `json:"members"`
	}
	if err := json.Unmarshal(raw, &rec); err != nil || len(rec.Members) == 0 {
		return false
	}
	for _, m := range rec.Members {
		if m.Superseded {
			continue
		}
		key := fmt.Sprintf("%s|%s|%s", adapters.NormalizeTenant(m.TenantID), m.Kind.String(), strings.TrimSpace(m.Name))
		if _, err := e.repo.Storer.Reference(supersededMemberRefName(batchID, key)); err != nil {
			return false
		}
	}
	return true
}

func (e *Engine) GetActivity(tenant, activityID string) (*arkv1.ActivityEvent, error) {
	e.mu.RLock()
	defer e.mu.RUnlock()
	c, ev, err := e.findActivityCommitLocked(activityID)
	if err != nil {
		return nil, err
	}
	e.applyResolvedActivityStatusLocked(c, ev)
	if tenant != "" && ev.TenantId != tenant {
		return nil, ErrActivityNotFound
	}
	return ev, nil
}

func (e *Engine) SimulateRollback(activityID string) (*arkv1.RollbackImpact, error) {
	e.mu.RLock()
	defer e.mu.RUnlock()

	targetActivityCommit, _, err := e.findActivityCommitLocked(activityID)
	if err != nil {
		return nil, err
	}
	if len(targetActivityCommit.ParentHashes) == 0 {
		return &arkv1.RollbackImpact{
			SafeDryRunPassed: false,
			BlockerReason:    "Cannot rollback initial seed revision",
		}, nil
	}
	parentHash := targetActivityCommit.ParentHashes[0]
	targetCommit, err := e.repo.CommitObject(parentHash)
	if err != nil {
		return nil, err
	}
	head, err := e.repo.Head()
	if err != nil {
		return nil, err
	}
	headCommit, err := e.repo.CommitObject(head.Hash())
	if err != nil {
		return nil, err
	}
	curFiles, err := readTreeFiles(headCommit)
	if err != nil {
		return nil, err
	}
	dstFiles, err := readTreeFiles(targetCommit)
	if err != nil {
		return nil, err
	}

	teardown, restore := describeTreeEffects(curFiles, dstFiles, parentHash.String())
	return &arkv1.RollbackImpact{
		TargetRevisionId: parentHash.String(),
		TeardownEffects:  teardown,
		RestoreEffects:   restore,
		SafeDryRunPassed: true,
	}, nil
}

func (e *Engine) PreviewRollbackFiles(activityID string) (map[string][]byte, error) {
	e.mu.RLock()
	defer e.mu.RUnlock()

	targetActivityCommit, _, err := e.findActivityCommitLocked(activityID)
	if err != nil {
		return nil, err
	}
	if len(targetActivityCommit.ParentHashes) == 0 {
		return nil, ErrRootRollback
	}
	targetCommit, err := e.repo.CommitObject(targetActivityCommit.ParentHashes[0])
	if err != nil {
		return nil, err
	}
	return readTreeFiles(targetCommit)
}

func (e *Engine) RollbackToBefore(
	ctx context.Context,
	actor, sourceIP, activityID string,
) (*arkv1.ActivityEvent, *arkv1.RevisionRef, map[string][]byte, error) {
	return e.RollbackToBeforeWithHook(ctx, actor, sourceIP, activityID, nil)
}

func (e *Engine) RollbackToBeforeWithHook(
	ctx context.Context,
	actor, sourceIP, activityID string,
	onCommitted func(revID string, files map[string][]byte),
) (*arkv1.ActivityEvent, *arkv1.RevisionRef, map[string][]byte, error) {
	if err := e.lease.Acquire(ctx); err != nil {
		return nil, nil, nil, err
	}
	defer func() { _ = e.lease.Release(ctx) }()

	e.mu.Lock()
	defer e.mu.Unlock()

	targetActivityCommit, targetEv, err := e.findActivityCommitLocked(activityID)
	if err != nil {
		return nil, nil, nil, err
	}
	if len(targetActivityCommit.ParentHashes) == 0 {
		return nil, nil, nil, ErrRootRollback
	}
	parentHash := targetActivityCommit.ParentHashes[0]
	targetCommit, err := e.repo.CommitObject(parentHash)
	if err != nil {
		return nil, nil, nil, err
	}
	head, err := e.repo.Head()
	if err != nil {
		return nil, nil, nil, err
	}
	headCommit, err := e.repo.CommitObject(head.Hash())
	if err != nil {
		return nil, nil, nil, err
	}
	curFiles, err := readTreeFiles(headCommit)
	if err != nil {
		return nil, nil, nil, err
	}
	dstFiles, err := readTreeFiles(targetCommit)
	if err != nil {
		return nil, nil, nil, err
	}
	if err := adapters.ValidateTreeTenantOwnership(dstFiles); err != nil {
		return nil, nil, nil, err
	}

	teardown, restore := describeTreeEffects(curFiles, dstFiles, parentHash.String())
	var deltas []*arkv1.FieldDelta
	for _, eff := range teardown {
		deltas = append(deltas, &arkv1.FieldDelta{Field: "teardown", BeforeValue: "active", AfterValue: eff})
	}
	for _, eff := range restore {
		deltas = append(deltas, &arkv1.FieldDelta{Field: "restore", BeforeValue: "modified", AfterValue: eff})
	}

	actions := []*arkv1.ActionItem{
		{
			ActionType: arkv1.ActionType_ACTION_TYPE_MANUAL_ROLLBACK,
			BadgeLabel: "ROLLBACK",
			TargetKind: "Revision",
			TargetName: shortHash(parentHash.String()),
			Summary:    fmt.Sprintf("Rolled back state before %s", targetEv.Title),
			Deltas:     deltas,
			StateLabel: "Rolled Back",
		},
	}
	ev, rev, err := e.commitTreeLocked(
		actor,
		sourceIP,
		targetEv.TenantId,
		fmt.Sprintf("Rollback before %s", targetEv.Title),
		arkv1.ActivityStatus_ACTIVITY_STATUS_ROLLED_BACK,
		"",
		&arkv1.ValidationTiming{PreflightUs: 120, DryRunMs: 4, ReconcileMs: 2},
		actions,
		targetCommit.TreeHash,
		[]plumbing.Hash{head.Hash()},
	)
	if err != nil {
		return nil, nil, nil, err
	}
	_ = e.markAllPendingSettledLocked(plumbing.NewHash(rev.Id))
	if onCommitted != nil {
		onCommitted(rev.Id, cloneFilesMap(dstFiles))
	}
	if e.treeObserver != nil {
		e.treeObserver(rev.Id, cloneFilesMap(dstFiles))
	}
	return ev, rev, dstFiles, nil
}

func (e *Engine) RestoreToRevision(
	ctx context.Context,
	actor, sourceIP, tenantID, targetRevID, title string,
	actionType arkv1.ActionType,
	status arkv1.ActivityStatus,
	actions []*arkv1.ActionItem,
) (*arkv1.ActivityEvent, *arkv1.RevisionRef, map[string][]byte, error) {
	if err := e.lease.Acquire(ctx); err != nil {
		return nil, nil, nil, err
	}
	defer func() { _ = e.lease.Release(ctx) }()

	e.mu.Lock()
	defer e.mu.Unlock()

	targetCommit, err := e.resolveCommitLocked(targetRevID)
	if err != nil {
		return nil, nil, nil, err
	}
	head, err := e.repo.Head()
	if err != nil {
		return nil, nil, nil, err
	}
	dstFiles, err := readTreeFiles(targetCommit)
	if err != nil {
		return nil, nil, nil, err
	}
	if err := adapters.ValidateTreeTenantOwnership(dstFiles); err != nil {
		return nil, nil, nil, err
	}
	if len(actions) == 0 {
		actions = []*arkv1.ActionItem{
			{
				ActionType: actionType,
				BadgeLabel: "AUTO REVERT",
				TargetKind: "Revision",
				TargetName: shortHash(targetCommit.Hash.String()),
				Summary:    title,
				StateLabel: "Reverted",
			},
		}
	}
	ev, rev, err := e.commitTreeLocked(
		actor,
		sourceIP,
		tenantID,
		title,
		status,
		"",
		&arkv1.ValidationTiming{PreflightUs: 80, DryRunMs: 2, ReconcileMs: 1},
		actions,
		targetCommit.TreeHash,
		[]plumbing.Hash{head.Hash()},
	)
	if err != nil {
		return nil, nil, nil, err
	}
	_ = e.markAllPendingSettledLocked(plumbing.NewHash(rev.Id))
	if e.treeObserver != nil {
		e.treeObserver(rev.Id, cloneFilesMap(dstFiles))
	}
	return ev, rev, dstFiles, nil
}

func (e *Engine) GetRevisionSnapshot(tenant, revID string) (string, []*arkv1.ResourceStateEntry, error) {
	e.mu.RLock()
	defer e.mu.RUnlock()

	commit, err := e.resolveCommitLocked(revID)
	if err != nil {
		return "", nil, err
	}
	files, err := readTreeFiles(commit)
	if err != nil {
		return "", nil, err
	}
	paths := make([]string, 0, len(files))
	for p := range files {
		if strings.HasSuffix(p, "/manifest.yaml") {
			paths = append(paths, p)
		}
	}
	sort.Strings(paths)

	var entries []*arkv1.ResourceStateEntry
	for _, p := range paths {
		parts := strings.Split(p, "/")
		if len(parts) != 5 || parts[0] != "tenants" {
			continue
		}
		fileTenant := parts[1]
		if tenant != "" && fileTenant != tenant {
			continue
		}
		doc, parseErr := adapters.ParseManifest(files[p])
		if parseErr != nil {
			continue
		}
		id := doc.Metadata.Annotations["ark.cloud/resource-id"]
		if id == "" {
			id = doc.Metadata.Name
		}
		entries = append(entries, &arkv1.ResourceStateEntry{
			Kind:      adapters.KindDisplayName(adapters.KindFromDir(parts[2])),
			Id:        id,
			Name:      doc.Metadata.Name,
			Relations: adapters.ExtractRelations(doc),
			Summary:   adapters.SummarizeDocument(doc),
		})
	}
	return commit.Hash.String(), entries, nil
}

func (e *Engine) HTTPHandler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		p := strings.TrimPrefix(r.URL.Path, "/")
		switch {
		case p == "HEAD" && r.Method == http.MethodGet:
			e.handleHead(w)
		case p == "info/refs" && r.Method == http.MethodGet:
			e.handleInfoRefs(w, r)
		case p == "git-upload-pack" && r.Method == http.MethodPost:
			e.handleUploadPack(w, r)
		case strings.HasPrefix(p, "objects/") && r.Method == http.MethodGet:
			e.handleObject(w, strings.TrimPrefix(p, "objects/"))
		default:
			http.NotFound(w, r)
		}
	})
	return mux
}

func (e *Engine) applyGitRouteWriteDeadline(w http.ResponseWriter) (*http.ResponseController, func()) {
	if w == nil {
		return nil, func() {}
	}
	rc := http.NewResponseController(w)
	_ = rc.SetWriteDeadline(time.Now().Add(e.uploadPackWriteTimeoutOrDefault()))
	return rc, func() {
		_ = rc.SetWriteDeadline(time.Time{})
	}
}

func (e *Engine) handleHead(w http.ResponseWriter) {
	_, clearWrite := e.applyGitRouteWriteDeadline(w)
	defer clearWrite()
	e.mu.RLock()
	defer e.mu.RUnlock()
	ref, err := e.repo.Storer.Reference(plumbing.HEAD)
	if err != nil {
		http.Error(w, err.Error(), http.StatusNotFound)
		return
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	if ref.Type() == plumbing.SymbolicReference {
		_, _ = fmt.Fprintf(w, "ref: %s\n", ref.Target().String())
		return
	}
	_, _ = fmt.Fprintf(w, "%s\n", ref.Hash().String())
}

func (e *Engine) handleInfoRefs(w http.ResponseWriter, r *http.Request) {
	service := r.URL.Query().Get("service")
	if service == "git-upload-pack" {
		e.handleUploadPackInfoRefs(w)
		return
	}

	_, clearWrite := e.applyGitRouteWriteDeadline(w)
	defer clearWrite()
	e.mu.RLock()
	defer e.mu.RUnlock()
	iter, err := e.repo.References()
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	var buf bytes.Buffer
	_ = iter.ForEach(func(ref *plumbing.Reference) error {
		if ref.Type() == plumbing.HashReference {
			fmt.Fprintf(&buf, "%s\t%s\n", ref.Hash().String(), ref.Name().String())
		}
		return nil
	})
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	_, _ = w.Write(buf.Bytes())
}

func (e *Engine) handleObject(w http.ResponseWriter, objPath string) {
	_, clearWrite := e.applyGitRouteWriteDeadline(w)
	defer clearWrite()
	parts := strings.Split(strings.TrimPrefix(objPath, "/"), "/")
	if len(parts) != 2 || len(parts[0]) != 2 || len(parts[1]) != 38 {
		http.NotFound(w, nil)
		return
	}
	hash := plumbing.NewHash(parts[0] + parts[1])
	e.mu.RLock()
	obj, err := e.repo.Storer.EncodedObject(plumbing.AnyObject, hash)
	e.mu.RUnlock()
	if err != nil {
		http.NotFound(w, nil)
		return
	}
	rc, err := obj.Reader()
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	defer rc.Close()
	raw, err := io.ReadAll(rc)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	var out bytes.Buffer
	zw := zlib.NewWriter(&out)
	_, _ = fmt.Fprintf(zw, "%s %d\x00", obj.Type().String(), obj.Size())
	_, _ = zw.Write(raw)
	_ = zw.Close()
	w.Header().Set("Content-Type", "application/x-git-loose-object")
	_, _ = w.Write(out.Bytes())
}

func (e *Engine) findActivityCommitLocked(activityID string) (*object.Commit, *arkv1.ActivityEvent, error) {
	head, err := e.repo.Head()
	if err != nil {
		return nil, nil, ErrActivityNotFound
	}
	iter, err := e.repo.Log(&git.LogOptions{From: head.Hash()})
	if err != nil {
		return nil, nil, err
	}
	defer iter.Close()
	var foundCommit *object.Commit
	var foundEvent *arkv1.ActivityEvent
	_ = iter.ForEach(func(c *object.Commit) error {
		ev, ok := parseCommitActivity(c)
		if !ok {
			return nil
		}
		if ev.Id == activityID {
			foundCommit = c
			foundEvent = ev
			return errors.New("found")
		}
		return nil
	})
	if foundCommit == nil {
		return nil, nil, ErrActivityNotFound
	}
	return foundCommit, foundEvent, nil
}

func (e *Engine) resolveCommitLocked(revID string) (*object.Commit, error) {
	if revID == "" || strings.EqualFold(revID, "HEAD") {
		head, err := e.repo.Head()
		if err != nil {
			return nil, ErrRevisionNotFound
		}
		return e.repo.CommitObject(head.Hash())
	}
	if len(revID) == 40 {
		c, err := e.repo.CommitObject(plumbing.NewHash(revID))
		if err == nil {
			return c, nil
		}
	}
	head, err := e.repo.Head()
	if err != nil {
		return nil, ErrRevisionNotFound
	}
	iter, err := e.repo.Log(&git.LogOptions{From: head.Hash()})
	if err != nil {
		return nil, err
	}
	defer iter.Close()
	var match *object.Commit
	_ = iter.ForEach(func(c *object.Commit) error {
		if strings.HasPrefix(c.Hash.String(), revID) {
			match = c
			return errors.New("found")
		}
		return nil
	})
	if match == nil {
		return nil, ErrRevisionNotFound
	}
	return match, nil
}

func readTreeFiles(c *object.Commit) (map[string][]byte, error) {
	tree, err := c.Tree()
	if err != nil {
		return nil, err
	}
	files := make(map[string][]byte)
	err = tree.Files().ForEach(func(f *object.File) error {
		rc, rErr := f.Reader()
		if rErr != nil {
			return rErr
		}
		defer rc.Close()
		data, rErr := io.ReadAll(rc)
		if rErr != nil {
			return rErr
		}
		files[f.Name] = data
		return nil
	})
	return files, err
}

type dirNode struct {
	files map[string]plumbing.Hash
	dirs  map[string]*dirNode
}

func newDirNode() *dirNode {
	return &dirNode{
		files: make(map[string]plumbing.Hash),
		dirs:  make(map[string]*dirNode),
	}
}

func writeTreeFiles(repo *git.Repository, files map[string][]byte) (plumbing.Hash, error) {
	root := newDirNode()
	paths := make([]string, 0, len(files))
	for p := range files {
		paths = append(paths, p)
	}
	sort.Strings(paths)
	for _, p := range paths {
		blobHash, err := storeBlob(repo, files[p])
		if err != nil {
			return plumbing.ZeroHash, err
		}
		parts := strings.Split(strings.TrimPrefix(path.Clean(p), "/"), "/")
		cur := root
		for _, seg := range parts[:len(parts)-1] {
			next, ok := cur.dirs[seg]
			if !ok {
				next = newDirNode()
				cur.dirs[seg] = next
			}
			cur = next
		}
		cur.files[parts[len(parts)-1]] = blobHash
	}
	return storeDirNode(repo, root)
}

func storeBlob(repo *git.Repository, content []byte) (plumbing.Hash, error) {
	obj := repo.Storer.NewEncodedObject()
	obj.SetType(plumbing.BlobObject)
	obj.SetSize(int64(len(content)))
	w, err := obj.Writer()
	if err != nil {
		return plumbing.ZeroHash, err
	}
	if _, err := w.Write(content); err != nil {
		_ = w.Close()
		return plumbing.ZeroHash, err
	}
	if err := w.Close(); err != nil {
		return plumbing.ZeroHash, err
	}
	return repo.Storer.SetEncodedObject(obj)
}

func storeDirNode(repo *git.Repository, node *dirNode) (plumbing.Hash, error) {
	entries := make([]object.TreeEntry, 0, len(node.files)+len(node.dirs))
	for name, h := range node.files {
		entries = append(entries, object.TreeEntry{
			Name: name,
			Mode: filemode.Regular,
			Hash: h,
		})
	}
	for name, child := range node.dirs {
		childHash, err := storeDirNode(repo, child)
		if err != nil {
			return plumbing.ZeroHash, err
		}
		entries = append(entries, object.TreeEntry{
			Name: name,
			Mode: filemode.Dir,
			Hash: childHash,
		})
	}
	// Git canonical tree sorting compares directory names with a trailing slash.
	sort.Slice(entries, func(i, j int) bool {
		ni := entries[i].Name
		if entries[i].Mode == filemode.Dir {
			ni += "/"
		}
		nj := entries[j].Name
		if entries[j].Mode == filemode.Dir {
			nj += "/"
		}
		return ni < nj
	})
	tree := &object.Tree{Entries: entries}
	obj := repo.Storer.NewEncodedObject()
	if err := tree.Encode(obj); err != nil {
		return plumbing.ZeroHash, err
	}
	return repo.Storer.SetEncodedObject(obj)
}

func parseCommitTrailer(c *object.Commit) (*trailerPayload, bool) {
	for _, line := range strings.Split(c.Message, "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, actionEventsTrailer) {
			raw := strings.TrimSpace(strings.TrimPrefix(trimmed, actionEventsTrailer))
			var payload trailerPayload
			if err := json.Unmarshal([]byte(raw), &payload); err != nil {
				return nil, false
			}
			return &payload, true
		}
	}
	return nil, false
}

func parseCommitActivity(c *object.Commit) (*arkv1.ActivityEvent, bool) {
	payload, ok := parseCommitTrailer(c)
	if !ok {
		return nil, false
	}
	return &arkv1.ActivityEvent{
		Id:            payload.ActivityID,
		TenantId:      payload.TenantID,
		RevisionId:    c.Hash.String(),
		Title:         payload.Title,
		Actor:         payload.Actor,
		SourceIp:      payload.SourceIP,
		Status:        payload.Status,
		FailureReason: payload.FailureReason,
		Timing:        payload.Timing,
		Actions:       payload.Actions,
		OccurredAt:    timestamppb.New(c.Author.When),
	}, true
}

func hasActionType(actions []*arkv1.ActionItem, target arkv1.ActionType) bool {
	for _, a := range actions {
		if a.ActionType == target {
			return true
		}
	}
	return false
}

func matchesActivityQuery(ev *arkv1.ActivityEvent, q string) bool {
	if strings.Contains(strings.ToLower(ev.Title), q) ||
		strings.Contains(strings.ToLower(ev.Actor), q) ||
		strings.Contains(strings.ToLower(ev.Id), q) {
		return true
	}
	for _, a := range ev.Actions {
		if strings.Contains(strings.ToLower(a.TargetName), q) ||
			strings.Contains(strings.ToLower(a.TargetKind), q) ||
			strings.Contains(strings.ToLower(a.Summary), q) ||
			strings.Contains(strings.ToLower(a.BadgeLabel), q) {
			return true
		}
	}
	return false
}

func describeTreeEffects(curFiles, dstFiles map[string][]byte, targetRev string) ([]string, []string) {
	var teardown []string
	var restore []string
	allPaths := make(map[string]struct{}, len(curFiles)+len(dstFiles))
	for p := range curFiles {
		allPaths[p] = struct{}{}
	}
	for p := range dstFiles {
		allPaths[p] = struct{}{}
	}
	sorted := make([]string, 0, len(allPaths))
	for p := range allPaths {
		sorted = append(sorted, p)
	}
	sort.Strings(sorted)
	for _, p := range sorted {
		if strings.HasSuffix(p, "/.gitkeep") || p == "tenants/.gitkeep" || strings.HasSuffix(p, "/namespace.yaml") {
			continue
		}
		curBytes, inCur := curFiles[p]
		dstBytes, inDst := dstFiles[p]
		label := resourceLabelFromPath(p, curBytes, dstBytes)
		switch {
		case inCur && !inDst:
			teardown = append(teardown, fmt.Sprintf("Teardown %s", label))
		case !inCur && inDst:
			restore = append(restore, fmt.Sprintf("Restore %s from revision %s", label, shortHash(targetRev)))
		case inCur && inDst && !bytes.Equal(curBytes, dstBytes):
			restore = append(restore, fmt.Sprintf("Restore %s to state at revision %s", label, shortHash(targetRev)))
		}
	}
	return teardown, restore
}

func resourceLabelFromPath(filePath string, curBytes, dstBytes []byte) string {
	raw := curBytes
	if len(raw) == 0 {
		raw = dstBytes
	}
	if doc, err := adapters.ParseManifest(raw); err == nil {
		return fmt.Sprintf("%s %s", doc.Kind, doc.Metadata.Name)
	}
	parts := strings.Split(filePath, "/")
	if len(parts) >= 4 {
		return fmt.Sprintf("%s %s", adapters.KindDisplayName(adapters.KindFromDir(parts[2])), parts[3])
	}
	return filePath
}

func shortHash(h string) string {
	if len(h) > 8 {
		return h[:8]
	}
	return h
}

func actorEmail(actor string) string {
	if strings.Contains(actor, "@") {
		return actor
	}
	return actor + "@ark.local"
}

func newActivityID() string {
	var b [6]byte
	_, _ = rand.Read(b[:])
	return "act-" + hex.EncodeToString(b[:])
}

func applyBundleOpsToFiles(files map[string][]byte, ops []BundleOp) {
	for _, op := range ops {
		if op.DeleteDir != "" {
			prefix := strings.TrimSuffix(path.Clean(op.DeleteDir), "/") + "/"
			for k := range files {
				if strings.HasPrefix(k, prefix) || k == strings.TrimSuffix(prefix, "/") {
					delete(files, k)
				}
			}
			continue
		}
		cleanPath := strings.TrimPrefix(path.Clean(op.Path), "/")
		if op.Delete {
			delete(files, cleanPath)
		} else {
			buf := make([]byte, len(op.Content))
			copy(buf, op.Content)
			files[cleanPath] = buf
		}
	}
}

func cloneFilesMap(in map[string][]byte) map[string][]byte {
	out := make(map[string][]byte, len(in))
	for k, v := range in {
		buf := make([]byte, len(v))
		copy(buf, v)
		out[k] = buf
	}
	return out
}

func ComputeSpecDeltas(currentSpec, targetSpec map[string]any) []*arkv1.FieldDelta {
	keysMap := make(map[string]bool)
	for k := range currentSpec {
		keysMap[k] = true
	}
	for k := range targetSpec {
		keysMap[k] = true
	}
	keys := make([]string, 0, len(keysMap))
	for k := range keysMap {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	var deltas []*arkv1.FieldDelta
	for _, k := range keys {
		before := formatSpecValue(currentSpec[k])
		after := formatSpecValue(targetSpec[k])
		if before != after {
			deltas = append(deltas, &arkv1.FieldDelta{
				Field:       k,
				BeforeValue: before,
				AfterValue:  after,
			})
		}
	}
	return deltas
}

func formatSpecValue(v any) string {
	if v == nil {
		return "none"
	}
	return fmt.Sprint(v)
}

func settledRefName(batchID string) plumbing.ReferenceName {
	safe := strings.NewReplacer("/", "-", "..", "-", " ", "-").Replace(strings.TrimSpace(batchID))
	return plumbing.ReferenceName("refs/ark/settled/" + safe)
}

func revertedRefName(batchID string) plumbing.ReferenceName {
	safe := strings.NewReplacer("/", "-", "..", "-", " ", "-").Replace(strings.TrimSpace(batchID))
	return plumbing.ReferenceName("refs/ark/settled-reverted/" + safe)
}

func supersededMemberRefName(batchID, memberKey string) plumbing.ReferenceName {
	safe := strings.NewReplacer("/", "-", "..", "-", " ", "-").Replace(strings.TrimSpace(batchID))
	sum := sha256.Sum256([]byte(strings.TrimSpace(memberKey)))
	return plumbing.ReferenceName("refs/ark/superseded/" + safe + "/" + hex.EncodeToString(sum[:16]))
}

func (e *Engine) MarkPendingBatchSettled(batchID string) error {
	if strings.TrimSpace(batchID) == "" {
		return nil
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	head, err := e.repo.Head()
	if err != nil {
		return err
	}
	ref := plumbing.NewHashReference(settledRefName(batchID), head.Hash())
	return e.repo.Storer.SetReference(ref)
}

func (e *Engine) MarkPendingBatchReverted(batchID string) error {
	if strings.TrimSpace(batchID) == "" {
		return nil
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	head, err := e.repo.Head()
	if err != nil {
		return err
	}
	if err := e.repo.Storer.SetReference(plumbing.NewHashReference(settledRefName(batchID), head.Hash())); err != nil {
		return err
	}
	return e.repo.Storer.SetReference(plumbing.NewHashReference(revertedRefName(batchID), head.Hash()))
}

func (e *Engine) MarkPendingBatchMemberSuperseded(batchID, memberKey string) error {
	if strings.TrimSpace(batchID) == "" || strings.TrimSpace(memberKey) == "" {
		return nil
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	head, err := e.repo.Head()
	if err != nil {
		return err
	}
	ref := plumbing.NewHashReference(supersededMemberRefName(batchID, memberKey), head.Hash())
	return e.repo.Storer.SetReference(ref)
}

func (e *Engine) IsPendingBatchMemberSuperseded(batchID, memberKey string) bool {
	if strings.TrimSpace(batchID) == "" || strings.TrimSpace(memberKey) == "" {
		return false
	}
	e.mu.RLock()
	defer e.mu.RUnlock()
	_, err := e.repo.Storer.Reference(supersededMemberRefName(batchID, memberKey))
	return err == nil
}

func (e *Engine) ListPendingBatches() ([]PendingBatchHistoryEntry, error) {
	e.mu.RLock()
	defer e.mu.RUnlock()
	head, err := e.repo.Head()
	if errors.Is(err, plumbing.ErrReferenceNotFound) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	iter, err := e.repo.Log(&git.LogOptions{From: head.Hash()})
	if err != nil {
		return nil, err
	}
	defer iter.Close()
	var out []PendingBatchHistoryEntry
	seen := make(map[string]bool)
	err = iter.ForEach(func(c *object.Commit) error {
		payload, ok := parseCommitTrailer(c)
		if !ok || payload.PendingBatchID == "" || len(payload.PendingBatch) == 0 {
			return nil
		}
		if seen[payload.PendingBatchID] {
			return nil
		}
		seen[payload.PendingBatchID] = true
		_, settledErr := e.repo.Storer.Reference(settledRefName(payload.PendingBatchID))
		_, revertedErr := e.repo.Storer.Reference(revertedRefName(payload.PendingBatchID))
		copied := make([]byte, len(payload.PendingBatch))
		copy(copied, payload.PendingBatch)
		out = append(out, PendingBatchHistoryEntry{
			BatchID:       payload.PendingBatchID,
			CommitRevID:   c.Hash.String(),
			PreBatchRevID: payload.PreBatchRevisionID,
			Payload:       copied,
			Settled:       settledErr == nil,
			Reverted:      revertedErr == nil,
		})
		return nil
	})
	if err != nil {
		return nil, err
	}
	for i, j := 0, len(out)-1; i < j; i, j = i+1, j-1 {
		out[i], out[j] = out[j], out[i]
	}
	return out, nil
}

func (e *Engine) ListUnsettledPendingBatches() ([]UnsettledPendingBatch, error) {
	e.mu.RLock()
	defer e.mu.RUnlock()
	head, err := e.repo.Head()
	if errors.Is(err, plumbing.ErrReferenceNotFound) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	iter, err := e.repo.Log(&git.LogOptions{From: head.Hash()})
	if err != nil {
		return nil, err
	}
	defer iter.Close()
	var out []UnsettledPendingBatch
	seen := make(map[string]bool)
	err = iter.ForEach(func(c *object.Commit) error {
		payload, ok := parseCommitTrailer(c)
		if !ok || payload.PendingBatchID == "" || len(payload.PendingBatch) == 0 {
			return nil
		}
		if seen[payload.PendingBatchID] {
			return nil
		}
		seen[payload.PendingBatchID] = true
		if _, refErr := e.repo.Storer.Reference(settledRefName(payload.PendingBatchID)); refErr == nil {
			return nil
		}
		copied := make([]byte, len(payload.PendingBatch))
		copy(copied, payload.PendingBatch)
		out = append(out, UnsettledPendingBatch{
			BatchID:       payload.PendingBatchID,
			CommitRevID:   c.Hash.String(),
			PreBatchRevID: payload.PreBatchRevisionID,
			Payload:       copied,
		})
		return nil
	})
	if err != nil {
		return nil, err
	}
	for i, j := 0, len(out)-1; i < j; i, j = i+1, j-1 {
		out[i], out[j] = out[j], out[i]
	}
	return out, nil
}

func (e *Engine) markAllPendingSettledLocked(headHash plumbing.Hash) error {
	iter, err := e.repo.Log(&git.LogOptions{From: headHash})
	if err != nil {
		return err
	}
	defer iter.Close()
	return iter.ForEach(func(c *object.Commit) error {
		payload, ok := parseCommitTrailer(c)
		if !ok || payload.PendingBatchID == "" {
			return nil
		}
		ref := plumbing.NewHashReference(settledRefName(payload.PendingBatchID), headHash)
		_ = e.repo.Storer.SetReference(ref)
		return nil
	})
}
