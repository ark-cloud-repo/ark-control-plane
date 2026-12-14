---- MODULE TLSMigration ----
EXTENDS Naturals

VARIABLES
    phase,
    legacy,
    target,
    targetDirSynced,
    targetVerified

vars == <<phase, legacy, target, targetDirSynced, targetVerified>>

Files == {"ca_crt", "ca_key", "tls_crt", "tls_key"}
Phases == {"Idle", "Copying", "TargetVerified", "CleaningLegacy", "Done", "ConflictFailed"}

TargetHasConflict == \E f \in Files : target[f] = "B"
LegacyCompleteA == \A f \in Files : legacy[f] = "A"
LegacyAnyPresent == \E f \in Files : legacy[f] = "A"
LegacyAllDeleted == \A f \in Files : legacy[f] = "Absent"
TargetCompleteA == \A f \in Files : target[f] = "A"

Init ==
    /\ phase = "Idle"
    /\ legacy \in [Files -> {"Absent", "A"}]
    /\ target \in [Files -> {"Absent", "A", "B"}]
    /\ LegacyCompleteA \/ TargetCompleteA
    /\ targetDirSynced = FALSE
    /\ targetVerified = FALSE

DetectConflict ==
    /\ phase = "Idle"
    /\ LegacyAnyPresent
    /\ TargetHasConflict
    /\ phase' = "ConflictFailed"
    /\ UNCHANGED <<legacy, target, targetDirSynced, targetVerified>>

PreflightPass ==
    /\ phase = "Idle"
    /\ LegacyAnyPresent
    /\ ~TargetHasConflict
    /\ \A f \in Files : legacy[f] = "A" \/ target[f] = "A"
    /\ phase' = "Copying"
    /\ targetDirSynced' = FALSE
    /\ targetVerified' = FALSE
    /\ UNCHANGED <<legacy, target>>

CopyFile(f) ==
    /\ f \in Files
    /\ phase = "Copying"
    /\ legacy[f] = "A"
    /\ target[f] = "Absent"
    /\ target' = [target EXCEPT ![f] = "A"]
    /\ targetDirSynced' = FALSE
    /\ targetVerified' = FALSE
    /\ UNCHANGED <<phase, legacy>>

SyncAndVerifyTarget ==
    /\ phase = "Copying"
    /\ TargetCompleteA
    /\ ~TargetHasConflict
    /\ targetDirSynced' = TRUE
    /\ targetVerified' = TRUE
    /\ phase' = "TargetVerified"
    /\ UNCHANGED <<legacy, target>>

StartCleanup ==
    /\ phase = "TargetVerified"
    /\ targetDirSynced
    /\ targetVerified
    /\ TargetCompleteA
    /\ phase' = "CleaningLegacy"
    /\ UNCHANGED <<legacy, target, targetDirSynced, targetVerified>>

RemoveLegacyFile(f) ==
    /\ f \in Files
    /\ phase = "CleaningLegacy"
    /\ targetDirSynced
    /\ targetVerified
    /\ TargetCompleteA
    /\ legacy[f] = "A"
    /\ legacy' = [legacy EXCEPT ![f] = "Absent"]
    /\ UNCHANGED <<phase, target, targetDirSynced, targetVerified>>

FinishCleanup ==
    /\ phase = "CleaningLegacy"
    /\ LegacyAllDeleted
    /\ TargetCompleteA
    /\ phase' = "Done"
    /\ UNCHANGED <<legacy, target, targetDirSynced, targetVerified>>

CrashAndRestart ==
    /\ phase \in {"Copying", "TargetVerified", "CleaningLegacy", "ConflictFailed"}
    /\ phase' = "Idle"
    /\ targetDirSynced' = FALSE
    /\ targetVerified' = FALSE
    /\ UNCHANGED <<legacy, target>>

IdempotentRestart ==
    /\ phase = "Done"
    /\ LegacyAllDeleted
    /\ TargetCompleteA
    /\ phase' = "Idle"
    /\ targetDirSynced' = FALSE
    /\ targetVerified' = FALSE
    /\ UNCHANGED <<legacy, target>>

NoopAlreadyMigrated ==
    /\ phase = "Idle"
    /\ LegacyAllDeleted
    /\ TargetCompleteA
    /\ phase' = "Done"
    /\ UNCHANGED <<legacy, target, targetDirSynced, targetVerified>>

TerminalStutter ==
    /\ phase \in {"Done", "ConflictFailed"}
    /\ UNCHANGED vars

Next ==
    \/ DetectConflict
    \/ PreflightPass
    \/ (\E f \in Files : CopyFile(f))
    \/ SyncAndVerifyTarget
    \/ StartCleanup
    \/ (\E f \in Files : RemoveLegacyFile(f))
    \/ FinishCleanup
    \/ CrashAndRestart
    \/ IdempotentRestart
    \/ NoopAlreadyMigrated
    \/ TerminalStutter

Spec == Init /\ [][Next]_vars

TypeOK ==
    /\ phase \in Phases
    /\ legacy \in [Files -> {"Absent", "A"}]
    /\ target \in [Files -> {"Absent", "A", "B"}]
    /\ targetDirSynced \in BOOLEAN
    /\ targetVerified \in BOOLEAN

NeverLoseCAKeyOrBundle ==
    \A f \in Files : legacy[f] = "A" \/ target[f] = "A"

NoDeleteBeforeTargetVerified ==
    (\E f \in Files : legacy[f] = "Absent") => (TargetCompleteA /\ ~TargetHasConflict)

NoDeleteDuringConflict ==
    TargetHasConflict => LegacyCompleteA

ConflictBlocksMutation ==
    /\ (phase = "ConflictFailed" => (TargetHasConflict /\ LegacyCompleteA))
    /\ (phase \in {"Copying", "TargetVerified", "CleaningLegacy", "Done"} => ~TargetHasConflict)

CleanupRequiresSyncAndVerify ==
    phase = "CleaningLegacy" => (targetDirSynced /\ targetVerified /\ TargetCompleteA)

DoneGuaranteesCAIdentityPreserved ==
    phase = "Done" => (TargetCompleteA /\ LegacyAllDeleted /\ ~TargetHasConflict)

====
