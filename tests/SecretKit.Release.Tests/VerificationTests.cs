using System.Diagnostics;
using System.Text;
using System.Xml.Linq;
using SecretKit.Release;

namespace SecretKit.Release.Tests;

public sealed class VerificationTests
{
    [Test]
    [Arguments("/*/*/AzureManagementOperationNativeCaptureTests/StatusDeniedVaultRecoverThrowingRetentionHookStillJoinsActualTask", 2)]
    [Arguments("/*/*/AzureManagementOperationNativeCaptureTests/StatusDeniedVaultRecoverGenericCaptureCannotGrantQualifiedMembership", 1)]
    [Arguments("/*/*/AzureManagementOperationNativeCaptureTests/StatusDeniedVaultRecoverOwnsOriginalStartAndDeniedTask", 2)]
    [Arguments("/*/*/AzureManagementOperationNativeCaptureTests/StatusDeniedVaultRecoverRequiresOriginalQualified201", 9)]
    [Arguments("/*/*/AzureManagementOperationNativeCaptureTests/StatusDeniedVaultRecoverUnqualifiedPollCannotMintDenial", 6)]
    [Arguments("/*/*/AzureVaultFixtureProvisionerTests/StatusDeniedVaultRecoverGenericJournalCannotEndOrSettleOriginalDispatch", 1)]
    [Arguments("/*/*/AzureVaultFixtureProvisionerTests/StatusDeniedVaultRecoverCorruptHistoryCannotReviveAfterRestoration", 9)]
    [Arguments("/*/*/AzureVaultFixtureProvisionerTests/StatusDeniedVaultRecoverNeverSelectedDeletedSetupPurgesWithoutRecovering", 2)]
    [Arguments("/*/*/AzureVaultFixtureProvisionerTests/StatusDeniedVaultRecoverLostCleanupResponseCannotReplayOrBorrowFreshAbsence", 2)]
    [Arguments("/*/*/AzureVaultFixtureProvisionerTests/StatusDeniedVaultRecoverRequiresCompletePreDeleteConfigurationAndOwnedTombstone", 24)]
    [Arguments("/*/*/AzureVaultFixtureProvisionerTests/StatusDeniedVaultRecoverDisposalJoinsActualBorrowers", 9)]
    [Arguments("/*/*/AzureVaultFixtureProvisionerTests/StatusDeniedVaultRecoverCleanupRequiresFreshFullSelectedConfiguration", 5)]
    [Arguments("/*/*/AzureVaultFixtureProvisionerTests/StatusDeniedVaultRecoverRequiresOriginalExclusionBeforeSetup", 7)]
    [Arguments("/*/*/AzureVaultFixtureProvisionerTests/StatusDeniedVaultRecoverLostContinuityCannotSettle", 2)]
    [Arguments("/*/*/AzureVaultFixtureProvisionerTests/StatusDeniedVaultRecoverFinalAbsenceRequiresDurableFlush", 1)]
    [Arguments("/*/*/AzureVaultFixtureProvisionerTests/StatusDeniedVaultRecoverJoinsOriginalTasksAndFullConfiguration", 2)]
    [Arguments("/*/*/AzureVaultFixtureProvisionerTests/StatusDeniedVaultRecoverRequiresIndependentCompletionAndOwnedConfiguration", 17)]
    [Arguments("/*/*/AzureVaultFixtureProvisionerTests/StatusDeniedVaultRecoverForeignHandleCannotConsumeOriginalCheck", 1)]
    [Arguments("/*/*/AzureVaultFixtureProvisionerTests/StatusDeniedVaultRecoverObservationFlushRetryPreservesOriginalCandidate", 2)]
    [Arguments("/*/*/AzureVaultFixtureProvisionerTests/StatusDeniedVaultRecoverColdCleanupRequiresDurableSettlement", 2)]
    [Arguments("/*/*/AzureManagementOperationResourceCollectorTests/StatusDeniedVaultRecoverTombstoneCannotDefaultMissingFields", 9)]
    [Arguments("/*/*/AzureManagementOperationResourceCollectorTests/StatusDeniedVaultRecoverTombstoneRequiresExactPreDeleteIdentity", 5)]
    [Arguments("/*/*/AzureManagementOperationResourceCollectorTests/StatusDeniedVaultRecoverAbsenceRequiresNativeErrorAgreement", 5)]
    [Arguments("/*/*/AzureManagementOperationResourceCollectorTests/StatusDeniedVaultRecoverGenericReadCannotGrantTypedProof", 1)]
    [Arguments("/*/*/AzureManagementOperationResourceCollectorTests/StatusDeniedVaultRecoverLateOriginalCallerCancellationRevokesReadProof", 1)]
    [Arguments("/*/*/AzureManagementOperationResourceCollectorTests/StatusDeniedVaultRecoverReadOwnsExactPhaseAndNativeTask", 12)]
    [Arguments("/*/*/AzureManagementOperationResourceCollectorTests/StatusDeniedVaultRecoverReadCannotDefaultMissingConfiguration", 16)]
    [Arguments("/*/*/InfisicalProjectFamilyTests/ProjectCleanupRequiresExactAbsenceAndCompleteObserverOmission", 4)]
    [Arguments("/*/*/InfisicalProjectFamilyTests/OrganizationGroupOwnershipRejectsInvalidProfileBeforeOwnership", 41)]
    [Arguments("/*/*/InfisicalProjectFamilyTests/OrganizationGroupOwnershipFaultsCannotCertifyEarlyFailure", 8)]
    [Arguments("/*/*/InfisicalProjectFamilyTests/OrganizationGroupOwnershipTemporalProfileMustBeExplicit", 2)]
    [Arguments("/*/*/InfisicalProjectFamilyTests/OrganizationGroupOwnershipNativeOwnerAssignmentCannotBeUnlinked", 1)]
    [Arguments("/*/*/InfisicalProjectFamilyTests/ProjectFixtureRequiresCreatorAuthorityAndExplicitObserverMembership", 1)]
    [Arguments("/*/*/FreePreviewProofTests/*", 64)]
    [Arguments("/*/*/InfisicalAuthenticationFamilyTests/RuntimeBootstrapRetainsOneAttemptAndRequiresIndependentLifetime", 25)]
    public async Task RecoveryAndOwnershipRequireExactOfflineCases(string filter, int minimum)
    {
        using var fixture = new Repository();
        var rule = Verification.Hosts.Single(host => host.Lane == "offline-conformance" && host.Filter == filter);
        await Assert.That(rule.Minimum).IsEqualTo(minimum);
        VerificationHost[] removed = Verification.Hosts.Where(host => host != rule).ToArray();
        VerificationHost[] lowered = Verification.Hosts.Select(host => host == rule
            ? host with { Minimum = minimum - 1 }
            : host).ToArray();
        await Assert.That(() => Verification.ValidateCoverage(fixture.Root, removed)).Throws<ReleaseException>();
        await Assert.That(() => Verification.ValidateCoverage(fixture.Root, lowered)).Throws<ReleaseException>();
    }

    [Test]
    public async Task OfflineCannotReceiveInputs()
    {
        using var fixture = new Repository();
        var inputs = new Dictionary<string, string> { ["SYNTHETIC_OFFLINE_SETTING"] = "denied" };
        await Assert.That(() => Verification.RunAsync(source: fixture.Root, lane: "offline-conformance", inputs))
            .Throws<ReleaseException>();
    }

    [Test]
    [Arguments("public-install", false)]
    [Arguments("post-pack", true)]
    public async Task CompiledPackageDiscoveryPreservesPublicAndCompleteLocalSelections(string lane, bool local)
    {
        VerificationHost host = Verification.Hosts.Single(item => item.Name == "SecretKit.Package.Tests" && item.Lane == lane);
        var start = new ProcessStartInfo("dotnet")
        {
            WorkingDirectory = Repository.Source,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            UseShellExecute = false
        };
        start.ArgumentList.Add(Path.Combine(Repository.Source,
            "tests/SecretKit.Package.Tests/bin/Release/net10.0/SecretKit.Package.Tests.dll"));
        start.ArgumentList.Add("--list-tests");
        if (host.Filter is not null)
        {
            start.ArgumentList.Add("--treenode-filter");
            start.ArgumentList.Add(host.Filter);
        }
        using var deadline = new CancellationTokenSource(TimeSpan.FromMinutes(1));
        using Process process = Process.Start(start)!;
        Task<string> stdout = process.StandardOutput.ReadToEndAsync(deadline.Token);
        Task<string> stderr = process.StandardError.ReadToEndAsync(deadline.Token);
        try
        {
            await process.WaitForExitAsync(deadline.Token);
            string discovery = await stdout;
            _ = await stderr;
            await Assert.That(process.ExitCode).IsEqualTo(0);
            await Assert.That(discovery.Contains("MinimalFamilyInstallsAndRunsWithoutProjectReferencesOrApplicationFrameworks",
                StringComparison.Ordinal)).IsTrue();
            await Assert.That(discovery.Contains("SelectedOriginalsExerciseSeparateIntegrationQualityScenarios",
                StringComparison.Ordinal)).IsEqualTo(local);
            await Assert.That(discovery.Contains("OriginalLocalProfileInstallsAndRunsIndependentModes",
                StringComparison.Ordinal)).IsEqualTo(local);
        }
        finally
        {
            if (!process.HasExited) process.Kill(entireProcessTree: true);
        }
    }

    [Test]
    public async Task PublicInstallDerivesSeparateStrictSelectionsFromTheVerifiedProfile()
    {
        var full = Verification.PublicInstallHosts(ReleaseProfile.Complete).Single();
        await Assert.That(full.Filter).IsEqualTo(Verification.PublicInstallFilter);
        await Assert.That(full.Minimum).IsGreaterThanOrEqualTo(27);
        var preview = Verification.PublicInstallHosts(ReleaseProfile.Preview);
        await Assert.That(preview.All(host => host.Minimum > 0 && host.Name == "SecretKit.Package.Tests")).IsTrue();
        await Assert.That(preview.Select(host => host.Filter!).ToArray()).IsEquivalentTo(new[]
        {
            "/*/*/PackedReadmeTests/*",
            "/*/*/PackageInstallTests/MinimalFamilyInstallsAndRunsWithoutProjectReferencesOrApplicationFrameworks",
            "/*/*/(PreviewInputTests|PlatformInstallTests)/*"
        });
        await Assert.That(() => Verification.PublicInstallHosts("controlled-installed-offline")).Throws<ReleaseException>();
    }

    [Test]
    public async Task PublicInstallRejectsMissingExplicitSelectorsBeforeChildren()
    {
        using var fixture = new Repository();
        await Assert.That(() => Verification.RunAsync(source: fixture.Root, lane: "public-install",
            new Dictionary<string, string>())).Throws<ReleaseException>();
        await Assert.That(Directory.Exists(Path.Combine(fixture.Root, "artifacts"))).IsFalse();
    }

    [Test]
    [Arguments("/*/*/ProcessLifetimeTests/*")]
    [Arguments("/*/*/OwnedSandboxTests/*")]
    [Arguments("/*/*/AzureVaultFixtureProvisionerTests/*Delivery*")]
    [Arguments("/*/*/AzureVaultFixtureProvisionerTests/Webhook*")]
    [Arguments("/*/*/AzureVaultFixtureProvisionerTests/HostedWebhook*")]
    [Arguments("/*/*/LocalProfileAdmissionTests/*")]
    [Arguments("/*/*/LocalNativeProofTests/*")]
    [Arguments("/*/*/LocalProfileFunctionalAdmissionTests/*")]
    [Arguments("/*/*/LocalProfileUpdateWitnessTests/*")]
    [Arguments("/*/*/InfisicalPeriodicRenewalGateTests/*")]
    [Arguments("/*/*/InfisicalRotationCancellationAdmissionTests/*")]
    [Arguments("/*/*/RuntimeHardeningAdmissionTests/*")]
    [Arguments("/*/*/EnterpriseHardeningAdmissionTests/*")]
    [Arguments("/*/*/PermissionFixtureHttpServerTests/*")]
    [Arguments("/*/*/InfisicalAuthenticationFieldTransitionTests/SetupStoresTheIdentityNameFromAnExactUtf8Frame")]
    [Arguments("/*/*/InfisicalAuthenticationFieldTransitionTests/SelectedFieldContrastsRejectNoOpsAndPreserveDeniedBaselines")]
    [Arguments("/*/*/InfisicalAuthenticationFieldTransitionTests/OmittedLdapLockoutRequiresPreservationOfEnabledBaseline")]
    [Arguments("/*/*/InfisicalAuthenticationFieldTransitionTests/OmittedLdapLockoutNumberRequiresPreservationOfSeed")]
    [Arguments("/*/*/InfisicalAuthenticationFieldTransitionTests/OmittedLdapTokenPolicyRequiresPreservationOfSeed")]
    [Arguments("/*/*/InfisicalAuthenticationFieldTransitionTests/InvalidTransitionWitnessCannotAdmit")]
    [Arguments("/*/*/InfisicalAuthenticationFieldTransitionTests/UpdatedMetadataWithoutAuthenticationTransitionCannotAdmit")]
    [Arguments("/*/*/InfisicalAuthenticationFieldTransitionTests/IssuedTokenPolicyMustFollowTheObservedConfiguration")]
    [Arguments("/*/*/InfisicalIdentityAuthenticationFamilyTests/ConfigurationBoundariesObserveFreshResourcesAndNeverReplay")]
    [Arguments("/*/*/LdapDeclarationTests/NativeLdapRequiresDeclaredManagementScopeBeforeOpen")]
    [Arguments("/*/*/InfisicalPermissionFamilyTests/OrganizationRoleAccessDoesNotEstablishRuntimePrincipal")]
    [Arguments("/*/*/InfisicalMemberPermissionEffectTests/EachOrganizationReadNeedsItsOwnIngressRequest")]
    [Arguments("/*/*/InfisicalGroupPermissionEffectTests/DeniedOrganizationGroupCreatesCannotReuseAnIngressRequest")]
    [Arguments("/*/*/InfisicalRolePermissionEffectTests/DeniedOrganizationRoleCreatesCannotReuseAnIngressRequest")]
    [Arguments("/*/*/InfisicalRolePermissionEffectTests/RoleCleanupRejectsUnmatchedTerminalActionEvidence")]
    [Arguments("/*/*/InfisicalGroupPermissionEffectTests/GroupCleanupRejectsUnmatchedTerminalActionEvidence")]
    [Arguments("/*/*/InfisicalMemberPermissionEffectTests/MemberCleanupRejectsUnmatchedTerminalActionEvidence")]
    [Arguments("/*/*/InfisicalRolePermissionEffectTests/FullPersistedRoleCannotBeReplacedByMetadataEcho")]
    [Arguments("/*/*/InfisicalGatewayPatchEffectTests/DirectInjectedEvidenceIsValidatedByHost")]
    [Arguments("/*/*/InfisicalGatewayPatchEffectTests/GatewaySeedAcknowledgementMustMatchOriginalSettlement")]
    [Arguments("/*/*/InfisicalGatewayPatchEffectTests/RejectedIdentitySeedCannotAuthorizeGatewayRemoval")]
    [Arguments("/*/*/GatewayPatchDeclarationTests/NativeGatewayPatchRequiresDeclaredManagementScopeBeforeOpen")]
    [Arguments("/*/*/InfisicalProxyPatchEffectTests/OriginalProxyCleanupRequiresSettlementDeleteAcknowledgmentAndTerminalInventory")]
    [Arguments("/*/*/InfisicalProxyPatchEffectTests/ConfiguredDeliveryCannotProveWrongFieldRejection")]
    [Arguments("/*/*/ProxyPatchDeclarationTests/NativeProxyPatchRequiresDeclaredManagementScopeBeforeProjectBootstrap")]
    [Arguments("/*/*/InfisicalSqlRotationPatchTests/UnsettledWorkOrBorrowedDamageCannotBeForceCleaned")]
    [Arguments("/*/*/InfisicalSqlRotationPatchTests/UnmatchedSeedCannotSelectAnObservationOrPatch")]
    [Arguments("/*/*/InfisicalSqlRotationPatchSourceTests/*")]
    [Arguments("/*/*/InfisicalDatabaseFamilyTests/*")]
    [Arguments("/*/*/InfisicalSqlRotationPatchCalibrationTests/PublicManagementSeamCalibratesSeparatePersistenceMaterialBackendAndJobJournals")]
    [Arguments("/*/*/InfisicalAuditPermissionEffectTests/UnclaimedSignedReadIngressCannotCertifyAuditPermission")]
    [Arguments("/*/*/InfisicalAuditPermissionEffectTests/SignedAccessSnapshotsMustPreservePriorDecisions")]
    [Arguments("/*/*/InfisicalAuditPermissionEffectTests/PublishedSeedRequiresUnambiguousCredentialIssuance")]
    [Arguments("/*/*/InfisicalAuditPermissionEffectTests/LostOriginalReceiptRemainsImmutableWithoutReplay")]
    [Arguments("/*/*/InfisicalAuditPermissionOriginalTests/OriginalSeedCensusMustAuthorizeReleaseBeforeAnyRemoval")]
    [Arguments("/*/*/InfisicalAuditPermissionSourceTests/CancelledSeedSettlesAtItsOwnDispatchBoundary")]
    [Arguments("/*/*/InfisicalAuditPermissionOriginalTests/OriginalPolicyAndActivationRequireTerminalCustodyBeforeRelease")]
    [Arguments("/*/*/InfisicalAuditPermissionSourceTests/LostPolicyWriteBeforeReturnedReceiptStillNeedsOriginalCensus")]
    [Arguments("/*/*/InfisicalAuditPermissionSourceTests/LostTemplateActivationUsesRecoveredMembershipBindings")]
    [Arguments("/*/*/InfisicalGovernanceFamilyTests/LostShareCreateCannotSettleCleanupWithoutItsOriginalId")]
    [Arguments("/*/*/InfisicalGovernanceFamilyTests/OriginalCreationFenceSettlesLostOrRejectedCreate")]
    [Arguments("/*/*/InfisicalGovernanceFamilyTests/UnprovenOriginalCreationNeverSelectsAnotherShare")]
    [Arguments("/*/*/InfisicalGovernanceFamilyTests/PendingShareOriginalBlocksRecipientAndCleanup")]
    [Arguments("/*/*/InfisicalGovernanceFamilyTests/SettledShareOriginalAllowsOnlyTheRemainingWork")]
    [Arguments("/*/*/InfisicalGovernanceFamilyTests/RecipientLookupAloneCannotArmSelectedShareMutation")]
    [Arguments("/*/*/InfisicalGovernanceFamilyTests/ObservedShareOperationDoesNotAttestAdministrativeRights")]
    [Arguments("/*/*/InfisicalProjectFamilyTests/OnlyMeasuredPrerequisitesAreConfirmed")]
    [Arguments("/*/*/InfisicalProjectFamilyTests/NativeOrganizationGroupExpiryRequiresDeclaredManagementScopeBeforeSetup")]
    [Arguments("/*/*/InfisicalProjectFamilyTests/NativeProjectMembershipExpiryRequiresDeclaredManagementScopeBeforeSetup")]
    [Arguments("/*/*/InfisicalPermissionFamilyTests/NativeTemporaryPrivilegeRequiresDeclaredManagementScopeBeforeSetup")]
    [Arguments("/*/*/InfisicalPermissionFamilyTests/OriginalProjectPrivilegeCleanupRequiresAcknowledgedId")]
    [Arguments("/*/*/InfisicalPermissionFamilyTests/OriginalLegacyPrivilegeRequiresIdBoundCleanupBeforeSetup")]
    [Arguments("/*/*/InfisicalPermissionFamilyTests/NegativePolicyAndReadbacksNeverConfirmUnknownPrimaryShapes")]
    [Arguments("/*/*/InfisicalShareObserverTests/FiniteShareRejectsMissingOrFalseExhaustion")]
    [Arguments("/*/*/InfisicalShareObserverTests/ShareDeliveryPreservesExplicitFiniteOrUnlimitedMeasurements")]
    [Arguments("/*/*/InfisicalGovernanceFamilyTests/FiniteShareDeliveryRespectsCapWithInjectedObserver")]
    [Arguments("/*/*/InfisicalGovernanceFamilyTests/ShareDeliveryMustStartAtTheObservedAccessCount")]
    [Arguments("/*/*/InfisicalLifecycleFamilyTests/RuntimeDefinitionCleanupRequiresClearedLeaseInventory")]
    [Arguments("/*/*/InfisicalDynamicValidationWitnessTests/ValidationCleanupDoesNotDeleteDefinitionOrFolderWithoutLeaseInventory")]
    [Arguments("/*/*/InfisicalDynamicValidationWitnessTests/ValidationCleanupRetainsDefinitionAndFolderAfterUncertainIssuance")]
    [Arguments("/*/*/InfisicalDynamicValidationWitnessTests/ValidationCleanupRetainsFolderWhenSeedDispatchIsUnsettled")]
    [Arguments("/*/*/InfisicalDynamicValidationWitnessTests/ValidationSeedCancellationRetainsFolderOnlyAfterDispatch")]
    [Arguments("/*/*/InfisicalDynamicValidationWitnessTests/ValidationCleanupRetainsFolderWhenRuleRemovalIsUnconfirmed")]
    [Arguments("/*/*/InfisicalRotationValidationWitnessTests/RotationValidationRetainsFolderWhenRotationRemovalIsUnconfirmed")]
    [Arguments("/*/*/InfisicalRotationValidationWitnessTests/RotationValidationRetainsProviderRecordsAfterIndeterminateManualDispatch")]
    [Arguments("/*/*/InfisicalRotationValidationWitnessTests/RotationValidationRetainsFolderAfterUnacknowledgedSeed")]
    [Arguments("/*/*/InfisicalDynamicValidationWitnessTests/ValidationRuleCleanupRetainsFolderAfterUnacknowledgedSeed")]
    [Arguments("/*/*/InfisicalGovernanceFamilyTests/CleanupNeverDeletesASubstitutedResourceId")]
    [Arguments("/*/*/InfisicalGovernanceFamilyTests/ShareCleanupRequiresConfirmedOrganization")]
    [Arguments("/*/*/InfisicalGovernanceFamilyTests/RenamedAcknowledgedShareCannotBeCertifiedAsCleaned")]
    [Arguments("/*/*/InfisicalGovernanceFamilyTests/CorroboratedShareDeletionAllowsAbsentResponseName")]
    [Arguments("/*/*/InfisicalSqlInputEffectTests/SqlSeedWithoutTerminalSettlementRetainsDefinitionAndFolder")]
    [Arguments("/*/*/InfisicalSqlInputEffectTests/SqlUpdateWithoutTerminalSettlementRetainsDefinitionLeaseAndFolder")]
    [Arguments("/*/*/InfisicalSqlInputEffectTests/SqlCleanupRequiresIndependentDefinitionAndLeaseAgreement")]
    [Arguments("/*/*/InfisicalSqlInputEffectTests/SqlCleanupLeavesReplacementDefinitionAndItsLeaseUntouched")]
    [Arguments("/*/*/InfisicalSqlInputEffectTests/SqlAppliedButAbsentFenceCannotAuthorizeCleanup")]
    [Arguments("/*/*/InfisicalSqlInputEffectTests/SqlCleanupRefusesAnInventoryContainingAnUnownedLease")]
    [Arguments("/*/*/InfisicalSqlInputEffectTests/SqlCleanupRetainsDefinitionWhenLeaseRevocationIsUnconfirmed")]
    [Arguments("/*/*/InfisicalNonSqlInputEffectTests/UpdateWithoutTerminalSettlementRetainsOwnedDefinition")]
    [Arguments("/*/*/InfisicalNonSqlInputEffectTests/SeedWithoutTerminalSettlementRetainsOwnedDefinitionAndFolder")]
    [Arguments("/*/*/InfisicalNonSqlInputEffectTests/CleanupDoesNotDeleteAReplacementDefinitionAtAnOwnedName")]
    [Arguments("/*/*/InfisicalNonSqlInputEffectTests/EitherNonemptyLeaseInventoryRetainsDefinitionAndFolder")]
    [Arguments("/*/*/InfisicalNonSqlInputEffectTests/LostOpenAndIncompleteClosePreserveBothFailureSignals")]
    [Arguments("/*/*/InfisicalNonSqlInputEffectTests/NativeNonSqlDefinitionChecksScopeBeforeSendingProfiles")]
    [Arguments("/*/*/InfisicalSqlInputEffectTests/RejectedSqlCloseDoesNotMaskLostOpen")]
    [Arguments("/*/*/InfisicalSqlInputEffectTests/NativeSqlDefinitionChecksScopeBeforeSendingProfiles")]
    [Arguments("/*/*/InfisicalSqlInputEffectTests/OmittedSqlInputsRequireTheOriginalCommittedUpdate")]
    [Arguments("/*/*/InfisicalRotationMutationTests/RejectedRotationCloseDoesNotMaskLostOpen")]
    [Arguments("/*/*/InfisicalRotationMutationTests/LateOriginalDeliveryCannotAuthorizeRotationRemoval")]
    [Arguments("/*/*/InfisicalRotationMutationTests/RejectedRecoveryCannotMaskLostSettlementOrRemoveRotation")]
    [Arguments("/*/*/InfisicalRotationMutationTests/OriginalReceiptAndRecoveryCensusMustAgreeBeforeRelease")]
    [Arguments("/*/*/InfisicalRotationMutationTests/RecoveryCannotRewriteAnAcceptedRotationSettlement")]
    [Arguments("/*/*/InfisicalRotationMutationTests/OriginalRotationEvidencePinsCanonicalOwnershipBeforeRecovery")]
    [Arguments("/*/*/InfisicalRotationMutationTests/IneligibleRecoveryDoesNotIssueDestructiveAuthority")]
    [Arguments("/*/*/InfisicalRotationMutationTests/ChangedIngressAfterRecoveryInvalidatesReleaseAtRemoval")]
    [Arguments("/*/*/InfisicalRotationMutationTests/LostSettlementRejectsWrappedOriginalGeneration")]
    [Arguments("/*/*/InfisicalRotationMutationTests/LostSettleCannotReleaseAnIdentityOmittedFromRecovery")]
    [Arguments("/*/*/InfisicalRotationMutationTests/LostSettleCanReleaseAfterJournaledIdentityAndResourceRetirement")]
    [Arguments("/*/*/InfisicalRotationMutationTests/FormerDestructiveCloseCannotReleaseAnOpenedRoot")]
    [Arguments("/*/*/InfisicalRotationMaterialTests/RejectedMaterialCloseDoesNotMaskLostOpen")]
    [Arguments("/*/*/RotationDeclarationTests/NativeRotationRequiresDeclaredScopeBeforeOpen")]
    [Arguments("/*/*/InfisicalAuthenticationFamilyTests/RejectedExpiryCloseDoesNotMaskLostArm")]
    [Arguments("/*/*/InfisicalAuthenticationFamilyTests/NativeExpiryArmRequiresSelectedDeploymentRelease")]
    [Arguments("/*/*/InfisicalAuthenticationExpiryObserverTests/NativeExpiryArmAcceptsOnlyTheAdmittedRuntimeRelease")]
    [Arguments("/*/*/InfisicalPeriodicRenewalTests/LostRenewalOpenRetainsDiagnosisAcrossCloseOutcomes")]
    [Arguments("/*/*/InfisicalPeriodicRenewalTests/NativeRenewalChecksScopeBeforeCredentialBearingOpen")]
    [Arguments("/*/*/InfisicalPeriodicRenewalTests/ForeignIngressAfterCommittedRenewalCannotAuthorizeRemoval")]
    [Arguments("/*/*/InfisicalPeriodicRenewalTests/PreSnapshotFailureRetainsDiagnosisAndOriginalRenewalPostAcrossRejectedRecovery")]
    [Arguments("/*/*/InfisicalPeriodicRenewalTests/OriginalRenewalReceiptAndRecoveryCensusMustAgreeBeforeRelease")]
    [Arguments("/*/*/InfisicalPeriodicRenewalTests/RecoveryCannotRewriteAnAcceptedRenewalSettlement")]
    [Arguments("/*/*/InfisicalPeriodicRenewalTests/RecoveryCannotOmitOwnedCaptureOrAcceptUnqualifiedLifetime")]
    [Arguments("/*/*/InfisicalPeriodicRenewalTests/SettlementRejectsBorrowedRowInReplacementAndSameCredentialMismatches")]
    [Arguments("/*/*/InfisicalPeriodicRenewalTests/QualifiedRenewalLifetimeRejectsOverflowAndMalformedBaselines")]
    [Arguments("/*/*/InfisicalPeriodicRenewalTests/ReceiptCommitCountAndExpectationContradictionsRejectRelease")]
    [Arguments("/*/*/InfisicalPeriodicRenewalTests/DirectRecoveryAndReleaseHttpBoundariesEnforceSingleUseAndExactCensus")]
    [Arguments("/*/*/InfisicalPeriodicRenewalTests/IneligibleRenewalRecoveryDoesNotIssueDestructiveAuthority")]
    [Arguments("/*/*/InfisicalPeriodicRenewalTests/ChangedIngressAfterRecoveryInvalidatesRenewalReleaseAtRemoval")]
    [Arguments("/*/*/InfisicalPeriodicRenewalTests/FormerDestructivePeriodicCloseCannotReleaseAnOpenedRoot")]
    [Arguments("/*/*/InfisicalRotationMutationTests/ScheduledSettlementRejectsContradictoryGenerationAccounting")]
    [Arguments("/*/*/InfisicalRotationMutationTests/PartialSettlementCannotClaimMoreQueuedRotationsThanGenerations")]
    [Arguments("/*/*/InfisicalRotationMutationTests/OriginalReceiptDistinguishesBeforeSendCancellationFromPossibleCommit")]
    [Arguments("/*/*/InfisicalRotationMutationTests/DeferredOriginalBackendWorkSettlesWithoutRedispatch")]
    [Arguments("/*/*/InfisicalRotationMutationTests/UnknownReceiptRemainsUnknownAcrossOriginalTerminalOutcomes")]
    [Arguments("/*/*/InfisicalRotationMutationTests/UnknownNonAppliedOriginalSeparatelyAccountsForPreexistingQueuedChange")]
    [Arguments("/*/*/InfisicalRotationCredentialHistoryTests/TwoSdkRotationsRetainPreviousPairAndRejectOnlyTheOverwrittenPair")]
    [Arguments("/*/*/InfisicalPeriodicRenewalTests/LostRenewalCertifiesExpiryAtButNotPastTheEstablishedCeiling")]
    [Arguments("/*/*/InfisicalPeriodicRenewalTests/InterruptedAttemptCannotConsumeAnotherRequestEvent")]
    [Arguments("/*/*/InfisicalPeriodicRenewalTests/SameCredentialRenewalCleansCopiesWithoutRevokingBorrowedRow")]
    [Arguments("/*/*/InfisicalAuthenticationExpiryObserverTests/ConfiguredPolicyDoesNotReplaceCapturedResponseLifetime")]
    [Arguments("/*/*/InfisicalAuthenticationExpiryObserverTests/LostReplyStillClosesOriginalAttemptAndDestroysKey")]
    [Arguments("/*/*/AzureManagementFixtureReleaseTests/UnsupportedOriginalStatusDenialRefusesBeforeFixtureSetup")]
    [Arguments("/*/*/AzureRuntimeFamilyTests/TagClearWitnessRequiresAnObservedBaselineAndPreservesUnselectedTags")]
    [Arguments("/*/*/AzurePropertyCleanupTests/VersionPairRequiresTheCompleteObserverInventory")]
    [Arguments("/*/*/AzureVaultFixtureProvisionerTests/WebhookDoesNotLinkReceiptAdmittedBeforeOriginalTriggerStarts")]
    [Arguments("/*/*/AzureVaultFixtureProvisionerTests/NotificationOriginalTaskMustDrainAfterNativeAcknowledgement")]
    [Arguments("/*/*/AzureVaultFixtureProvisionerTests/NotificationRawProofSurvivesOuterSdkCancellationButNotBeforeDrain")]
    [Arguments("/*/*/AzureVaultFixtureProvisionerTests/NotificationDisposalJoinsEveryOriginalBorrower")]
    [Arguments("/*/*/AzureVaultFixtureProvisionerTests/RejectedWebhookBatchDoesNotPublishItsValidPrefix")]
    [Arguments("/*/*/AzureVaultFixtureProvisionerTests/WebhookDoesNotPublishBatchCanceledBeforeCommit")]
    [Arguments("/*/*/AzureVaultFixtureProvisionerTests/WebhookAppliesCumulativeEventLimitWithoutPublishingAnOverflowingBatch")]
    [Arguments("/*/*/AzureNotificationFixtureReleaseTests/NotificationObservationRequiresExactUnorderedTriggerMembership")]
    [Arguments("/*/*/AzureNotificationFixtureReleaseTests/OriginalVersionTriggerRequiresReadContrastWithoutConfirmingIdentity")]
    [Arguments("/*/*/AzureNotificationFixtureReleaseTests/InstalledNotificationRegistrationRefusesPopulatedFixtureSettings")]
    [Arguments("/*/*/AzureNotificationFixtureReleaseTests/DeniedNotificationReadRequiresBoundUnchangedState")]
    [Arguments("/*/*/AzureVaultFixtureProvisionerTests/SignedDeliveryRequiresBodyToMatchDeclaredLength")]
    [Arguments("/*/*/AzureManagementOperationNativeCaptureTests/NotificationWebhookAuthenticationNativePairRoundtrips")]
    [Arguments("/*/*/AzureManagementOperationNativeCaptureTests/NotificationWebhookAuthenticationNativeReadDoesNotSupplyMissingAuthority")]
    [Arguments("/*/*/AzureManagementOperationNativeCaptureTests/NotificationWebhookAuthenticationNativeReadReturnsActualFieldsNotRequestedPair")]
    [Arguments("/*/*/AzureNotificationFixtureReleaseTests/NotificationObservationRejectsEvidenceOutsideTheArmedWindow")]
    [Arguments("/*/*/AzureNotificationFixtureReleaseTests/MutationObservationRequiresEvidenceStrictlyAfterItsBaseline")]
    [Arguments("/*/*/AzureNotificationFixtureReleaseTests/NotificationDeleteRequiresConsistentScopedExclusionIdentity")]
    [Arguments("/*/*/AzureNotificationFixtureReleaseTests/NotificationReadRequiresDisjointScopedDeliveryAndExclusionIdentity")]
    [Arguments("/*/*/AzureRoleFixtureReleaseTests/FailedReleaseDoesNotMaskPrimaryRolePrepareFailure")]
    [Arguments("/*/*/AzureNotificationFixtureReleaseTests/OriginalPreparationFailureReleasesOnlyOriginalSelector")]
    [Arguments("/*/*/AzureNotificationFixtureReleaseTests/OriginalHandlerRequiresClosedDrainedExactOwnedAbsence")]
    [Arguments("/*/*/AzureManagementFamilyTests/RemovedSubscriptionRequiresAnExclusionForEveryConfiguredEvent")]
    [Arguments("/*/*/AzureVaultFixtureProvisionerTests/StatusUnknownNotificationUpdateHistoricalFlushRetryClosesBeforeReleaseMeasurement")]
    [Arguments("/*/*/AzureVaultFixtureProvisionerTests/StatusUnknownNotificationUpdateIndependentHistoricalFlushRetryClosesBeforeReleaseMeasurement")]
    [Arguments("/*/*/AzureVaultFixtureProvisionerTests/StatusUnknownNotificationUpdateCancellationHistoricalFlushRetryClosesBeforeReleaseMeasurement")]
    [Arguments("/*/*/InfisicalIdentityFamilyTests/TemplateUnlinkRemovesAuthMethodFromExactIdentityReadback")]
    [Arguments("/*/*/InfisicalIdentityFamilyTests/CleanupRequiresAcknowledgedIdentityAndCompleteScopedAbsence")]
    [Arguments("/*/*/InfisicalIdentityFamilyTests/IdentityListRequiresMatchingObserverInventoryAfterSelection")]
    [Arguments("/*/*/InfisicalIdentityFamilyTests/EveryExecutableVariantAndCaseUsesOwnedStateThroughPublicSdk")]
    [Arguments("/*/*/InfisicalIdentitySearchEffectTests/LdapLastLoginSelectedPageMatchesIndependentEnd")]
    [Arguments("/*/*/InfisicalIdentityTemplateEffectTests/OriginalTemplateCleanupRequiresValidatedCreateOwnership")]
    [Arguments("/*/*/InfisicalIdentityTemplateEffectTests/OriginalLdapTemplateRequiresAcknowledgementBeforeAttachOrLogin")]
    [Arguments("/*/*/InfisicalIdentityTemplateEffectTests/OriginalSelectedTemplateDeleteRequiresPresentUnusedTarget")]
    [Arguments("/*/*/AzurePropertyCleanupTests/RecoveryWitnessRequiresBothExactVersionsOrNeither")]
    [Arguments("/*/*/AzurePropertyCleanupTests/TagClearReportsEffectOnlyWithBothExactValues")]
    [Arguments("/*/*/AzurePropertyCleanupTests/PropertyCleanupRequiresSettledOwnedVersions")]
    [Arguments("/*/*/AzurePropertyCleanupTests/LifecycleStatusCleanupRequiresCompleteActiveAbsence")]
    [Arguments("/*/*/AzurePropertyCleanupTests/DeleteStatusRequiresExactDeletedSecretEvidence")]
    [Arguments("/*/*/AzureRecoveryPreflightTests/SelectedRecoveryRequiresAnExactDeletedSeed")]
    [Arguments("/*/*/AzureBackupRestoreWitnessTests/RestoredVersionMatchesOnlyTheSelectedVaultAndSeededMetadata")]
    [Arguments("/*/*/AzureRestoreInventoryTests/RestoreRequiresCompleteInventoryOfTheExactDestinationSecret")]
    [Arguments("/*/*/AzureRestoreInventoryTests/AppliedRestoreDoesNotDeleteAnUnverifiedDestination")]
    [Arguments("/*/*/AzureRestoreInventoryTests/RestoreCleansUpSourceWhenOnlyFirstSeedSucceeds")]
    [Arguments("/*/*/AzureRestoreInventoryTests/RestoreDoesNotDeleteSourceWithoutExactAcknowledgedSeedInventory")]
    [Arguments("/*/*/AzureRestoreInventoryTests/RestoreRejectedBeforeDispatchDoesNotDeleteDestination")]
    [Arguments("/*/*/AzureRestoreInventoryTests/RestoreWithoutAnAcknowledgedResponseDoesNotDeleteDestination")]
    [Arguments("/*/*/AzureRestoreInventoryTests/RestoreDeniedByProviderDoesNotDeleteDestination")]
    [Arguments("/*/*/AzureRestoreInventoryTests/BackupWitnessCleansUpItsAcknowledgedSetupRestore")]
    [Arguments("/*/*/AzureRestoreInventoryTests/BackupWitnessWithLostSetupRestoreResponseDoesNotDeleteDestination")]
    [Arguments("/*/*/AzureRestoreInventoryTests/RestoreCleanupRequiresCompleteDestinationAbsence")]
    [Arguments("/*/*/AzureClientObserverCoordinatesTests/ExactReadRequiresIndependentObserverCoordinates")]
    [Arguments("/*/*/AzureClientObserverCoordinatesTests/InvalidSeedMustNotReturnSelectedMaterial")]
    [Arguments("/*/*/AzureClientObserverCoordinatesTests/VaultInventoryRequiresExactIndependentBaseIdentifiers")]
    [Arguments("/*/*/AzureClientObserverCoordinatesTests/CleanupDeletesOnlyIndependentlyVerifiedFixtureNames")]
    [Arguments("/*/*/AzureAuditEffectValidationTests/DeadlineRequiresSelectedTriggerInExactQueryWindow")]
    [Arguments("/*/*/AzureRoleFixtureProvisionerTests/AuditNonReturningQueriesRequireExactIndependentTrigger")]
    [Arguments("/*/*/AzureVaultFixtureProvisionerTests/OriginalPurgeStatusRejectsObservationsBeforeTheBaseline")]
    [Arguments("/*/*/AzureVaultFixtureProvisionerTests/OriginalPurgeStatusHandlerJoinsIndependentStateAndExactOwnedAbsence")]
    [Arguments("/*/*/AzureVaultFixtureProvisionerTests/StatusDeniedPurgeStatusRowsRunOriginalDeniedHandler")]
    [Arguments("/*/*/AzureVaultFixtureProvisionerTests/OriginalGetVaultRequiresUnambiguousIndependentProvisioningState")]
    [Arguments("/*/*/AzureRoleFixtureProvisionerTests/AuditOriginalHandlerUsesSourceOwnedOriginalSetAndStrictRelease")]
    [Arguments("/*/*/AzureRoleFixtureProvisionerTests/OriginalRoleMutationReportsPermissionObservationWithoutPrincipalAuthority")]
    [Arguments("/*/*/AzureRoleFixtureProvisionerTests/OriginalRoleMutationRequiresNonOverlappingObservations")]
    [Arguments("/*/*/AzureVaultFixtureProvisionerTests/OriginalPolicyHandlerUsesNativeServiceWitnessAndOriginalCleanup")]
    [Arguments("/*/*/AzureVaultNotificationEffectValidationTests/SingleDeletedVaultRequiresExactIndependentMetadata")]
    [Arguments("/*/*/AzureManagementFamilyTests/WebhookEvidenceCannotReuseAnEventIdForDifferentTypes")]
    [Arguments("/*/*/AzureRoleEffectValidationTests/SuccessfulMutationPreservesUnrelatedAssignmentInventory")]
    [Arguments("/*/*/AzureRoleAdministrationCollectorTests/InjectedDeadlineIsBoundedWithoutSleepingOrPropagationPolling")]
    [Arguments("/*/*/AzureVaultAdministrationCollectorTests/DeferredTimerCannotExtendTheArmedMetadataWindow")]
    [Arguments("/*/*/AzureManagementOperationStatusCollectorTests/CredentialAcquisitionCannotExtendTheArmedStatusWindow")]
    [Arguments("/*/*/InfisicalStaticFamilyTests/AppliedUpdateRequiresChangedValueAndIndependentVersionAdvance")]
    [Arguments("/*/*/InfisicalStaticFamilyTests/(StaticChangeRequiresOriginalReceiptAndSettledApproval|LostWriteCannotSelectUnchangedMaterialAsProof|StaticMutationRequiresIndependentStateAndOwnedCleanup)")]
    [Arguments("/*/*/InfisicalImportPolicyFamilyTests/FolderDeletionRequiresOriginalIdAndNameToBeAbsent")]
    [Arguments("/*/*/InfisicalImportPolicyFamilyTests/FolderCleanupRequiresOwnedDescendants")]
    [Arguments("/*/*/InfisicalProjectFamilyTests/ProjectProjectionsRequireBoundRolesAndIds")]
    [Arguments("/*/*/InfisicalImportPolicyFamilyTests/ValidationCleanupNeverReplaysAnUnsettledRuleDeletion")]
    [Arguments("/*/*/InfisicalProjectFamilyTests/UncertainRemovalCannotReplayDuringCleanup")]
    [Arguments("/*/*/InfisicalProjectFamilyTests/OriginalOrganizationGroupSetupRequiresAcknowledgedOwnership")]
    [Arguments("/*/*/InfisicalProjectFamilyTests/PermanentMembershipRequiresOnlyTheSelectedRole")]
    [Arguments("/*/*/InfisicalProjectFamilyTests/OriginalProjectTemplateRequiresAcknowledgedOwnership")]
    [Arguments("/*/*/InfisicalProjectFamilyTests/(OrganizationGroupOwnershipRequiresParentTopology|OrganizationGroupOwnershipNativeShapeUsesBearerContextAndScopedCleanup)")]
    [Arguments("/*/*/InfisicalImportPolicyFamilyTests/SelectedValidationInventoryRequiresCompleteAndDistinctRules")]
    [Arguments("/*/*/InfisicalAuthenticationFamilyTests/RevocationRequiresUnaffectedRuntimeAccess")]
    [Arguments("/*/*/InfisicalGovernanceFamilyTests/GenericAuditSetterRequiresIndependentEvent")]
    [Arguments("/*/*/InfisicalIdentityAuthenticationFamilyTests/KubernetesAttachInterruptionRequiresConstructibleRequest")]
    [Arguments("/*/*/InfisicalPermissionFamilyTests/TemporalPrivilegeCleanupRequiresSettledOwnedAttempt")]
    [Arguments("/*/*/AzureRecoveryPreflightTests/LifecycleCleanupRequiresSettledOwnedVersions")]
    [Arguments("/*/*/InfisicalImportPolicyFamilyTests/TagCleanupRequiresAcknowledgedAndIndependentlyVerifiedIdentity")]
    [Arguments("/*/*/InfisicalImportPolicyFamilyTests/EveryOrganizationVariantAndCaseUsesItsTypedBranch")]
    [Arguments("/*/*/InfisicalImportPolicyFamilyTests/EnvironmentCleanupRequiresAcknowledgedAndCorroboratedIdentity")]
    [Arguments("/*/*/InfisicalImportPolicyFamilyTests/EnvironmentObservationRequiresExactConcealmentAndDeletedMetadata")]
    [Arguments("/*/*/InfisicalImportPolicyFamilyTests/ImportDeletionRequiresExactAbsenceAndEmptyOwnedDestination")]
    [Arguments("/*/*/InfisicalImportPolicyFamilyTests/ImportedGroupOrderDistinguishesEnvironmentsSharingAPath")]
    [Arguments("/*/*/InfisicalImportPolicyFamilyTests/DestinationContractGapStaysUnavailableAfterActualSdkObservation")]
    [Arguments("/*/*/InfisicalImportPolicyFamilyTests/SuccessfulImportDoesNotCertifyPrincipalsOrDeployedApiRevision")]
    [Arguments("/*/*/InfisicalImportPolicyFamilyTests/ImportEffectObservationRequiresExactIndependentSeedInventory")]
    [Arguments("/*/*/InfisicalImportPolicyFamilyTests/ImportEffectObservationRejectsAReplacementInThePostRemovalInventory")]
    [Arguments("/*/*/InfisicalImportPolicyFamilyTests/UnacknowledgedImportRemovalRequiresConfirmedDestinationCleanup")]
    [Arguments("/*/*/InfisicalImportPolicyFamilyTests/SelectedImportObservationRejectsContradictoryConfiguration")]
    [Arguments("/*/*/InfisicalStaticFamilyTests/BulkDeletionPreservesUnselectedSeed")]
    [Arguments("/*/*/InfisicalStaticFamilyTests/BulkCreatePersonalInterruptionRequiresAReachableSendBoundary")]
    [Arguments("/*/*/InfisicalStaticFamilyTests/BulkCleanupRequiresEveryOriginalItemToSettle")]
    [Arguments("/*/*/InfisicalStaticFamilyTests/AppliedBulkResultRequiresARealTransition")]
    [Arguments("/*/*/InfisicalBulkAuxiliaryEffectTests/IneligibleBulkRecoveryCannotAuthorizeStorageRemovalOrDropRegistration")]
    [Arguments("/*/*/InfisicalBulkAuxiliaryEffectTests/RejectedBulkRecoveryRetainsPrimaryDiagnosisAndOwnedStorage")]
    [Arguments("/*/*/InfisicalBulkAuxiliaryEffectTests/NativeBulkAuxiliaryChecksScopeBeforeProtectedBaselineOpen")]
    [Arguments("/*/*/InfisicalBulkAuxiliaryEffectTests/ChangedBulkStateAfterRecoveryInvalidatesReleaseAtRemoval")]
    [Arguments("/*/*/InfisicalBulkAuxiliaryEffectTests/BulkRecoveryCannotRewriteSettledFactsOrContradictReceipt")]
    [Arguments("/*/*/InfisicalBulkAuxiliaryEffectTests/FormerDestructiveBulkCloseCannotRemoveOwnedStorage")]
    [Arguments("/*/*/InfisicalBulkAuxiliaryEffectTests/DirectBulkRecoveryAndReleaseHttpBoundariesEnforceSingleUse")]
    [Arguments("/*/*/InfisicalBulkAuxiliaryEffectTests/IndependentStoragePermissionAndTerminalFaultsCannotPass")]
    [Arguments("/*/*/InfisicalBulkAuxiliaryEffectTests/HostRejectsUnboundDirectInjectedSourceEvidence")]
    [Arguments("/*/*/InfisicalStaticFamilyTests/StaticFolderCleanupRequiresVerifiedIdentityAndConfirmedDescendantAbsence")]
    [Arguments("/*/*/InfisicalStaticFamilyTests/ImportedReadRetainsSourceUntilDestinationRemovalIsConfirmed")]
    [Arguments("/*/*/InfisicalStaticFamilyTests/(PinnedReadRetainsUnsettledSetupWithoutReplay|PortableReadSelectsExactVersionResolutionAndSource|ReadStillRequiresIndependentStateAcrossDispatchBoundaries|ScopedInspectionDistinguishesSelectedMetadataFromIncompleteListing|InventoryRequiresFullIndependentStateAndDownstreamAccess|NativeReadRequiresQualifiedRevisionAndIndependentExactScope|NativeInventoryRequiresIndependentRevisionsAndExpectedCoverage)")]
    [Arguments("/*/*/InfisicalImportPolicyFamilyTests/ValidationDeletionRejectsASameNameReplacement")]
    [Arguments("/*/*/InfisicalImportPolicyFamilyTests/ValidationCleanupRequiresUnambiguousExactOwnedIdentity")]
    [Arguments("/*/*/InfisicalImportPolicyFamilyTests/ExactEventBarriersRetainReceiptsAndNeverReplay")]
    [Arguments("/*/*/InfisicalStaticFamilyTests/PortableInventoryRequiresExpectedVersionsInBothLists")]
    [Arguments("/*/*/InfisicalLifecycleFamilyTests/DynamicDeletionRequiresOriginalIdToBeAbsentFromInventory")]
    [Arguments("/*/*/InfisicalLifecycleFamilyTests/DynamicCleanupRequiresAcknowledgedDefinitionIdentity")]
    [Arguments("/*/*/InfisicalLifecycleFamilyTests/LifecycleFolderCleanupPreservesPendingDiagnosis")]
    [Arguments("/*/*/InfisicalLifecycleFamilyTests/LifecycleFolderCleanupRequiresVerifiedIdentityAndExactAbsence")]
    [Arguments("/*/*/InfisicalLifecycleFamilyTests/DefaultDatabaseRotationFixtureRejectsIndependentMismatchAndFailedCleanup")]
    [Arguments("/*/*/InfisicalLifecycleFamilyTests/DefaultDatabaseRotationFixtureUsesTypedManagementAndRemovesOwnedConfiguration")]
    [Arguments("/*/*/InfisicalLifecycleFamilyTests/RegisteredDefaultRotationPreservesDiagnosisOnBackendCleanup")]
    [Arguments("/*/*/InfisicalLifecycleFamilyTests/LegacyGetTokenCancellationRequiresTheDeclaredSessionState")]
    [Arguments("/*/*/InfisicalAuthenticationIssuanceOriginalTests/DeniedProofPacketMustMatchBeforeFixtureSetup")]
    [Arguments("/*/*/InfisicalAuthenticationIssuanceOriginalTests/PendingRecoveryCannotAuthorizeIssuanceRemoval")]
    [Arguments("/*/*/InfisicalAuthenticationIssuanceOriginalTests/RejectedIssuanceRecoveryRetainsPrimaryDiagnosisAndOriginalLogin")]
    [Arguments("/*/*/InfisicalAuthenticationIssuanceOriginalTests/NativeAuthenticationIssuanceChecksScopeBeforeCapabilityBearingReserve")]
    [Arguments("/*/*/InfisicalAuthenticationIssuanceTests/IneligibleIssuanceRecoveryDoesNotIssueDestructiveAuthority")]
    [Arguments("/*/*/InfisicalAuthenticationIssuanceTests/ChangedIssuanceStateAfterRecoveryInvalidatesReleaseAtRemoval")]
    [Arguments("/*/*/InfisicalAuthenticationIssuanceTests/IssuanceRecoveryCannotRewriteSettledFactsOrContradictReceipt")]
    [Arguments("/*/*/InfisicalAuthenticationIssuanceTests/FormerDestructiveIssuanceCloseCannotReleaseAnOpenedRoot")]
    [Arguments("/*/*/InfisicalAuthenticationIssuanceTests/DirectIssuanceRecoveryAndReleaseHttpBoundariesEnforceSingleUse")]
    [Arguments("/*/*/InfisicalAuthenticationIssuanceCalibrationTests/PrivateSourceRejectsRebindingOrReplayBeforeProviderDispatch")]
    [Arguments("/*/*/InfisicalAuthenticationFamilyTests/CanceledRevocationCannotPassFromAnUnfencedSnapshot")]
    [Arguments("/*/*/InfisicalAuthenticationFamilyTests/RevocationRequiresExactlyOneIssuedInventoryRow")]
    [Arguments("/*/*/InfisicalAuthenticationFamilyTests/UniversalLoginAdmitsCoordinatesBeforeFixtureSetup")]
    [Arguments("/*/*/InfisicalIdentityAuthenticationFamilyTests/CloudAttachInterruptionRequiresConstructibleRequest")]
    [Arguments("/*/*/InfisicalIdentityAuthenticationFamilyTests/SpiffeAttachInterruptionRequiresConstructibleRequest")]
    [Arguments("/*/*/InfisicalSpiffeRefreshGateTests/RejectedSpiffeRecoveryRetainsPrimaryDiagnosisAndOwnedResources")]
    [Arguments("/*/*/InfisicalSpiffeRefreshGateTests/ForeignSpiffeIngressCannotAuthorizeCacheRemovalOrDropRegistration")]
    [Arguments("/*/*/InfisicalSpiffeRefreshGateTests/NativeSpiffeRefreshChecksScopeBeforeCapabilityBearingOpen")]
    [Arguments("/*/*/InfisicalSpiffeRefreshGateTests/ChangedSpiffeStateAfterRecoveryInvalidatesReleaseAtRemoval")]
    [Arguments("/*/*/InfisicalSpiffeRefreshGateTests/SpiffeRecoveryCannotRewriteSettledFactsOrContradictReceipt")]
    [Arguments("/*/*/InfisicalSpiffeRefreshSourceTests/FenceRejectsLateSameIdentityIngressAndCannotHideItInCleanup")]
    [Arguments("/*/*/InfisicalSpiffeRefreshSourceTests/FormerDestructiveSpiffeCloseCannotRemoveOwnedCacheOrTokens")]
    [Arguments("/*/*/InfisicalSpiffeRefreshSourceTests/DirectSpiffeRecoveryAndReleaseHttpBoundariesEnforceSingleUse")]
    [Arguments("/*/*/InfisicalSpiffeRefreshSourceTests/LostSourceReplyStillClosesRootWithoutReplay")]
    [Arguments("/*/*/InfisicalProjectFamilyTests/CleanupRejectsAProjectIdSubstitutedUnderTheOwnedSlug")]
    [Arguments("/*/*/InfisicalWorkloadTransitionEffectTests/IneligibleWorkloadRecoveryCannotAuthorizeResourceRemovalOrDropRegistration")]
    [Arguments("/*/*/InfisicalWorkloadTransitionEffectTests/RejectedWorkloadRecoveryRetainsPrimaryDiagnosisAndOwnedResources")]
    [Arguments("/*/*/InfisicalWorkloadTransitionEffectTests/NativeWorkloadTransitionChecksScopeBeforeCapabilityBearingReserve")]
    [Arguments("/*/*/InfisicalWorkloadTransitionEffectTests/ChangedWorkloadStateAfterRecoveryInvalidatesReleaseAtRemoval")]
    [Arguments("/*/*/InfisicalWorkloadTransitionEffectTests/WorkloadRecoveryCannotRewriteSettledFactsOrContradictReceipt")]
    [Arguments("/*/*/InfisicalWorkloadTransitionSourceTests/FormerDestructiveWorkloadCloseCannotRemoveOwnedResources")]
    [Arguments("/*/*/InfisicalWorkloadTransitionSourceTests/DirectWorkloadRecoveryAndReleaseHttpBoundariesEnforceSingleUse")]
    [Arguments("/*/*/InfisicalWorkloadTransitionSourceTests/CollisionRecoveryCannotCloseAnotherOwnedRoot")]
    [Arguments("/*/*/InfisicalWorkloadTransitionSourceTests/OriginalRootCloseDrainsPreenrolledIssuerWithoutOpenReply")]
    [Arguments("/*/*/InfisicalWorkloadTransitionGateTests/OriginalRoutesRejectIndependentCausalFaults")]
    [Arguments("/*/*/InfisicalAuthTemplatePermissionEffectTests/IneligibleAuthTemplateRecoveryCannotAuthorizeResourceRemovalOrDropRegistration")]
    [Arguments("/*/*/InfisicalAuthTemplatePermissionEffectTests/RejectedAuthTemplateRecoveryRetainsPrimaryDiagnosisAndOwnedResources")]
    [Arguments("/*/*/InfisicalAuthTemplatePermissionEffectTests/NativeAuthTemplatePermissionChecksScopeBeforeCapabilityBearingReserve")]
    [Arguments("/*/*/InfisicalAuthTemplatePermissionEffectTests/ChangedAuthTemplateStateAfterRecoveryInvalidatesReleaseAtRemoval")]
    [Arguments("/*/*/InfisicalAuthTemplatePermissionEffectTests/AuthTemplateRecoveryCannotContradictLiveOriginalReceipt")]
    [Arguments("/*/*/InfisicalAuthTemplatePermissionEffectTests/PersistedStateNotMutationResponseDeterminesSuccess")]
    [Arguments("/*/*/InfisicalAuthTemplatePermissionSourceTests/FormerDestructiveAuthTemplateCloseCannotRemoveOwnedResources")]
    [Arguments("/*/*/InfisicalAuthTemplatePermissionSourceTests/DirectAuthTemplateRecoveryAndReleaseHttpBoundariesEnforceSingleUse")]
    [Arguments("/*/*/InfisicalAuthTemplatePermissionSourceTests/OriginalRootRecoversCanonicalResourcesWithoutAnyOpenResponse")]
    [Arguments("/*/*/InfisicalAuthTemplatePermissionSourceTests/CleanupFencesAndDrainsIssuerAdmittedBeforeLostOpen")]
    [Arguments("/*/*/InfisicalAuthTemplatePermissionOriginalTests/LostOriginalOutcomeReconcilesWithoutMutationReplay")]
    [Arguments("/*/*/InfisicalAuthenticationFamilyTests/IneligibleExpiryRecoveryCannotDestroyKeyOrDropRegistration")]
    [Arguments("/*/*/InfisicalAuthenticationFamilyTests/RejectedExpiryRecoveryAfterObserveFailureRetainsPrimaryDiagnosisAndRegistration")]
    [Arguments("/*/*/InfisicalAuthenticationExpiryObserverTests/FormerDestructiveExpiryCloseCannotDestroyKeyOrDropRegistration")]
    [Arguments("/*/*/InfisicalAuthenticationExpiryObserverTests/DirectExpiryRecoveryAndReleaseHttpBoundariesEnforceSingleUse")]
    [Arguments("/*/*/InfisicalAuthenticationExpiryObserverTests/ChangedExpiryStateAfterRecoveryInvalidatesReleaseAtRemoval")]
    [Arguments("/*/*/InfisicalAuthenticationExpiryObserverTests/CloseWindowFailureDoesNotMaskPrimaryCallbackException")]
    [Arguments("/*/*/InfisicalAuthenticationExpiryObserverTests/ExpiryRecoveryCannotContradictLiveLoginReceipt")]
    [Arguments("/*/*/InfisicalRotationMaterialTests/IneligibleMaterialRecoveryCannotRemoveOwnedResourcesOrDropRegistration")]
    [Arguments("/*/*/InfisicalRotationMaterialTests/RejectedMaterialRecoveryAfterReadFailureRetainsPrimaryDiagnosisAndResources")]
    [Arguments("/*/*/InfisicalRotationMaterialTests/FormerDestructiveMaterialCloseCannotRemoveOwnedResources")]
    [Arguments("/*/*/InfisicalRotationMaterialTests/DirectMaterialRecoveryAndReleaseHttpBoundariesEnforceSingleUse")]
    [Arguments("/*/*/InfisicalRotationMaterialTests/ChangedMaterialStateAfterRecoveryInvalidatesReleaseAtRemoval")]
    [Arguments("/*/*/InfisicalRotationMaterialTests/MaterialRecoveryCannotContradictObservedReadStatus")]
    [Arguments("/*/*/InfisicalSqlInputEffectTests/IneligibleSqlRecoveryCannotRemoveRootOrDropRegistration")]
    [Arguments("/*/*/InfisicalSqlInputEffectTests/RejectedSqlRecoveryAfterObserveFailureRetainsPrimaryDiagnosisAndRoot")]
    [Arguments("/*/*/InfisicalSqlInputEffectTests/FormerDestructiveSqlCloseCannotRemoveOwnedRoot")]
    [Arguments("/*/*/InfisicalSqlInputEffectTests/DirectSqlRecoveryAndReleaseHttpBoundariesEnforceSingleUse")]
    [Arguments("/*/*/InfisicalSqlInputEffectTests/ChangedSqlStateAfterRecoveryInvalidatesReleaseAtRemoval")]
    [Arguments("/*/*/InfisicalSqlInputObserverTests/SqlRecoveryCannotContradictLiveMutationReceipt")]
    [Arguments("/*/*/InfisicalNonSqlInputEffectTests/IneligibleNonSqlRecoveryCannotRemoveRootOrDropRegistration")]
    [Arguments("/*/*/InfisicalNonSqlInputEffectTests/RejectedNonSqlRecoveryAfterObserveFailureRetainsPrimaryDiagnosisAndRoot")]
    [Arguments("/*/*/InfisicalNonSqlInputEffectTests/FormerDestructiveNonSqlCloseCannotRemoveOwnedRoot")]
    [Arguments("/*/*/InfisicalNonSqlInputEffectTests/DirectNonSqlRecoveryAndReleaseHttpBoundariesEnforceSingleUse")]
    [Arguments("/*/*/InfisicalNonSqlInputEffectTests/ChangedNonSqlStateAfterRecoveryInvalidatesReleaseAtRemoval")]
    [Arguments("/*/*/InfisicalNonSqlInputObserverTests/NonSqlRecoveryCannotContradictLiveMutationReceipt")]
    [Arguments("/*/*/InfisicalGatewayInvocationTests/NativeHeartbeatMustWitnessThisInvocation")]
    [Arguments("/*/*/InfisicalGovernanceFamilyTests/LostGatewayCreationDoesNotAuthenticateAnUnboundGateway")]
    [Arguments("/*/*/InfisicalGovernanceFamilyTests/GatewayCleanupRequiresAcknowledgedIdentity")]
    [Arguments("/*/*/InfisicalGovernanceFamilyTests/AuditCleanupRequiresAcknowledgedScope")]
    [Arguments("/*/*/InfisicalAuditObserverTests/(AuditChannelBindsOwnedScopeEventAndCleanupWithoutRetainingSelectedTokens|SubstitutedAuditEventOrCleanupCannotBecomeMeasurement|AuditCleanupRejectsUnsupportedContractBeforeSetupToken)")]
    [Arguments("/*/*/(MetadataPermissionLifecycleTests|PermissionFixtureOwnerCleanupTests)/*")]
    [Arguments("/*/*/NativeInfrastructureTests/ExactInventoryRegistersEveryAzureCase")]
    [Arguments("/*/*/NativeInfrastructureTests/ExactInventoryRegistersEveryInfisicalCase")]
    [Arguments("/*/*/InfisicalProjectFamilyTests/OriginalProjectInviteObservesExactExplicitViewer")]
    [Arguments("/*/*/InfisicalProjectFamilyTests/OriginalProjectGroupSeedRequiresAcknowledgedOwnership")]
    [Arguments("/*/*/InfisicalProjectFamilyTests/OriginalProjectIdentityListsRequireAcknowledgedSeed")]
    [Arguments("/*/*/InfisicalProjectFamilyTests/ProjectCreationEnrolsObserverFromCreatorAndCleansWithoutReplay")]
    [Arguments("/*/*/InfisicalProjectFamilyTests/OriginalTemplateProjectCreatesRequireCorroboratedOwnership")]
    [Arguments("/*/*/InfisicalProjectFamilyTests/OriginalTemporalMembershipRequiresCorroboratedControlProject")]
    [Arguments("/*/*/InfisicalPermissionFamilyTests/OriginalTemporalPrivilegeRequiresCorroboratedControlProject")]
    [Arguments("/*/*/InfisicalScopedAccessEffectTests/OriginalScopedGroupProjectsRequireCorroboratedOwnership")]
    [Arguments("/*/*/InfisicalScopedAccessEffectTests/OriginalScopedGroupsRequireCorroboratedOwnership")]
    [Arguments("/*/*/InfisicalScopedAccessEffectTests/OriginalScopedContrastIdentitiesRequireAcknowledgedOwnership")]
    [Arguments("/*/*/InfisicalScopedAccessEffectTests/OriginalScopedReadRoleRequiresOwnedSeedAndGroupAbsence")]
    [Arguments("/*/*/InfisicalPermissionFamilyTests/OriginalOrganizationRoleRequiresCorroboratedGroupSeed")]
    [Arguments("/*/*/InfisicalIdentityAuthenticationFamilyTests/OriginalIdentityAuthenticationRequiresCorroboratedDeniedProject")]
    [Arguments("/*/*/InfisicalIdentityAuthenticationFamilyTests/OriginalWorkloadRequiresAcknowledgedIdentityOwnership")]
    [Arguments("/*/*/InfisicalGovernanceFamilyTests/OriginalProxyRequiresAcknowledgedFixtureOwnership")]
    [Arguments("/*/*/InfisicalPermissionFamilyTests/OriginalRoleRequiresCorroboratedCreateOwnership")]
    [Arguments("/*/*/InfisicalIdentityAuthenticationFamilyTests/OriginalOrganizationIdentityMembershipRequiresOwnedOrder")]
    [Arguments("/*/*/InfisicalIdentityAuthenticationFamilyTests/OriginalAuthenticationCanaryRequiresOwnedProjectRole")]
    [Arguments("/*/*/InfisicalIdentityAuthenticationFamilyTests/OriginalOrganizationUserListRequiresUniqueMembershipIds")]
    [Arguments("/*/*/InfisicalDatabaseFamilyTests/OriginalPostgresDeleteRequiresProjectWideIdAbsence")]
    public Task EverySafeConformanceSelectionIsRequired(string filter) =>
        AssertRequiredSafeConformanceSelectionAsync(filter);

    [Test]
    public Task OfflineProjectConnectionSelectionRequiresExactMethodAndFloor() =>
        AssertRequiredSafeConformanceSelectionAsync(
            "/*/*/InfisicalDatabaseFamilyTests/OriginalProjectConnectionListsRejectValidUnexpectedRows");

    private static async Task AssertRequiredSafeConformanceSelectionAsync(string filter)
    {
        using var fixture = new Repository();
        await Assert.That(Verification.Hosts.Count(host => host.Lane == "offline-conformance" &&
            host.Filter == filter)).IsEqualTo(1);
        VerificationHost[] omitted = Verification.Hosts.Where(host => host.Filter != filter).ToArray();

        await Assert.That(() => Verification.ValidateCoverage(fixture.Root, omitted)).Throws<ReleaseException>();
        int? floor = filter switch
        {
            "/*/*/InfisicalRotationMutationTests/LateOriginalDeliveryCannotAuthorizeRotationRemoval" => 1,
            "/*/*/InfisicalRotationMutationTests/RejectedRecoveryCannotMaskLostSettlementOrRemoveRotation" => 1,
            "/*/*/InfisicalRotationMutationTests/OriginalReceiptAndRecoveryCensusMustAgreeBeforeRelease" => 7,
            "/*/*/InfisicalRotationMutationTests/RecoveryCannotRewriteAnAcceptedRotationSettlement" => 7,
            "/*/*/InfisicalRotationMutationTests/OriginalRotationEvidencePinsCanonicalOwnershipBeforeRecovery" => 2,
            "/*/*/InfisicalRotationMutationTests/IneligibleRecoveryDoesNotIssueDestructiveAuthority" => 2,
            "/*/*/InfisicalRotationMutationTests/ChangedIngressAfterRecoveryInvalidatesReleaseAtRemoval" => 1,
            "/*/*/InfisicalRotationMutationTests/LostSettlementRejectsWrappedOriginalGeneration" => 2,
            "/*/*/InfisicalRotationMutationTests/LostSettleCannotReleaseAnIdentityOmittedFromRecovery" => 3,
            "/*/*/InfisicalRotationMutationTests/LostSettleCanReleaseAfterJournaledIdentityAndResourceRetirement" => 1,
            "/*/*/InfisicalRotationMutationTests/FormerDestructiveCloseCannotReleaseAnOpenedRoot" => 1,
            "/*/*/InfisicalPeriodicRenewalTests/ForeignIngressAfterCommittedRenewalCannotAuthorizeRemoval" => 1,
            "/*/*/InfisicalPeriodicRenewalTests/PreSnapshotFailureRetainsDiagnosisAndOriginalRenewalPostAcrossRejectedRecovery" => 2,
            "/*/*/InfisicalPeriodicRenewalTests/OriginalRenewalReceiptAndRecoveryCensusMustAgreeBeforeRelease" => 12,
            "/*/*/InfisicalPeriodicRenewalTests/RecoveryCannotRewriteAnAcceptedRenewalSettlement" => 9,
            "/*/*/InfisicalPeriodicRenewalTests/RecoveryCannotOmitOwnedCaptureOrAcceptUnqualifiedLifetime" => 12,
            "/*/*/InfisicalPeriodicRenewalTests/SettlementRejectsBorrowedRowInReplacementAndSameCredentialMismatches" => 3,
            "/*/*/InfisicalPeriodicRenewalTests/QualifiedRenewalLifetimeRejectsOverflowAndMalformedBaselines" => 1,
            "/*/*/InfisicalPeriodicRenewalTests/ReceiptCommitCountAndExpectationContradictionsRejectRelease" => 5,
            "/*/*/InfisicalPeriodicRenewalTests/DirectRecoveryAndReleaseHttpBoundariesEnforceSingleUseAndExactCensus" => 1,
            "/*/*/InfisicalPeriodicRenewalTests/IneligibleRenewalRecoveryDoesNotIssueDestructiveAuthority" => 3,
            "/*/*/InfisicalPeriodicRenewalTests/ChangedIngressAfterRecoveryInvalidatesRenewalReleaseAtRemoval" => 2,
            "/*/*/InfisicalPeriodicRenewalTests/FormerDestructivePeriodicCloseCannotReleaseAnOpenedRoot" => 1,
            "/*/*/InfisicalGovernanceFamilyTests/OriginalCreationFenceSettlesLostOrRejectedCreate" => 8,
            "/*/*/InfisicalGovernanceFamilyTests/UnprovenOriginalCreationNeverSelectsAnotherShare" => 8,
            "/*/*/InfisicalGovernanceFamilyTests/PendingShareOriginalBlocksRecipientAndCleanup" => 3,
            "/*/*/InfisicalGovernanceFamilyTests/SettledShareOriginalAllowsOnlyTheRemainingWork" => 6,
            "/*/*/InfisicalGovernanceFamilyTests/RecipientLookupAloneCannotArmSelectedShareMutation" => 2,
            "/*/*/InfisicalAuditPermissionOriginalTests/OriginalSeedCensusMustAuthorizeReleaseBeforeAnyRemoval" => 5,
            "/*/*/InfisicalAuditPermissionSourceTests/CancelledSeedSettlesAtItsOwnDispatchBoundary" => 2,
            "/*/*/InfisicalAuditPermissionOriginalTests/OriginalPolicyAndActivationRequireTerminalCustodyBeforeRelease" => 8,
            "/*/*/InfisicalAuditPermissionSourceTests/LostPolicyWriteBeforeReturnedReceiptStillNeedsOriginalCensus" => 5,
            "/*/*/InfisicalAuditPermissionSourceTests/LostTemplateActivationUsesRecoveredMembershipBindings" => 1,
            "/*/*/InfisicalSqlRotationPatchTests/UnsettledWorkOrBorrowedDamageCannotBeForceCleaned" => 6,
            "/*/*/InfisicalSqlRotationPatchTests/UnmatchedSeedCannotSelectAnObservationOrPatch" => 9,
            "/*/*/InfisicalSqlRotationPatchSourceTests/*" => 44,
            "/*/*/InfisicalDatabaseFamilyTests/*" => 40,
            "/*/*/InfisicalGatewayPatchEffectTests/GatewaySeedAcknowledgementMustMatchOriginalSettlement" => 1,
            "/*/*/InfisicalRolePermissionEffectTests/RoleCleanupRejectsUnmatchedTerminalActionEvidence" => 5,
            "/*/*/InfisicalGroupPermissionEffectTests/GroupCleanupRejectsUnmatchedTerminalActionEvidence" => 5,
            "/*/*/InfisicalMemberPermissionEffectTests/MemberCleanupRejectsUnmatchedTerminalActionEvidence" => 5,
            "/*/*/InfisicalPermissionFamilyTests/OriginalProjectPrivilegeCleanupRequiresAcknowledgedId" => 12,
            "/*/*/InfisicalPermissionFamilyTests/OriginalLegacyPrivilegeRequiresIdBoundCleanupBeforeSetup" => 4,
            "/*/*/InfisicalIdentityFamilyTests/CleanupRequiresAcknowledgedIdentityAndCompleteScopedAbsence" => 18,
            "/*/*/InfisicalIdentityFamilyTests/IdentityListRequiresMatchingObserverInventoryAfterSelection" => 7,
            "/*/*/InfisicalIdentityFamilyTests/EveryExecutableVariantAndCaseUsesOwnedStateThroughPublicSdk" => 1,
            "/*/*/InfisicalIdentitySearchEffectTests/LdapLastLoginSelectedPageMatchesIndependentEnd" => 3,
            "/*/*/InfisicalIdentityTemplateEffectTests/OriginalTemplateCleanupRequiresValidatedCreateOwnership" => 11,
            "/*/*/InfisicalIdentityTemplateEffectTests/OriginalLdapTemplateRequiresAcknowledgementBeforeAttachOrLogin" => 4,
            "/*/*/InfisicalIdentityTemplateEffectTests/OriginalSelectedTemplateDeleteRequiresPresentUnusedTarget" => 9,
            "/*/*/InfisicalProjectFamilyTests/OriginalProjectInviteObservesExactExplicitViewer" => 5,
            "/*/*/InfisicalProjectFamilyTests/OriginalProjectGroupSeedRequiresAcknowledgedOwnership" => 10,
            "/*/*/InfisicalProjectFamilyTests/OriginalProjectIdentityListsRequireAcknowledgedSeed" => 6,
            "/*/*/InfisicalProjectFamilyTests/ProjectCreationEnrolsObserverFromCreatorAndCleansWithoutReplay" => 11,
            "/*/*/InfisicalProjectFamilyTests/OriginalTemplateProjectCreatesRequireCorroboratedOwnership" => 7,
            "/*/*/InfisicalProjectFamilyTests/OriginalTemporalMembershipRequiresCorroboratedControlProject" => 3,
            "/*/*/InfisicalPermissionFamilyTests/OriginalTemporalPrivilegeRequiresCorroboratedControlProject" => 3,
            "/*/*/InfisicalScopedAccessEffectTests/OriginalScopedGroupProjectsRequireCorroboratedOwnership" => 6,
            "/*/*/InfisicalScopedAccessEffectTests/OriginalScopedGroupsRequireCorroboratedOwnership" => 12,
            "/*/*/InfisicalScopedAccessEffectTests/OriginalScopedContrastIdentitiesRequireAcknowledgedOwnership" => 8,
            "/*/*/InfisicalScopedAccessEffectTests/OriginalScopedReadRoleRequiresOwnedSeedAndGroupAbsence" => 13,
            "/*/*/InfisicalPermissionFamilyTests/OriginalOrganizationRoleRequiresCorroboratedGroupSeed" => 3,
            "/*/*/InfisicalIdentityAuthenticationFamilyTests/OriginalIdentityAuthenticationRequiresCorroboratedDeniedProject" => 3,
            "/*/*/InfisicalIdentityAuthenticationFamilyTests/OriginalWorkloadRequiresAcknowledgedIdentityOwnership" => 7,
            "/*/*/InfisicalGovernanceFamilyTests/OriginalProxyRequiresAcknowledgedFixtureOwnership" => 12,
            "/*/*/InfisicalPermissionFamilyTests/OriginalRoleRequiresCorroboratedCreateOwnership" => 11,
            "/*/*/InfisicalIdentityAuthenticationFamilyTests/OriginalOrganizationIdentityMembershipRequiresOwnedOrder" => 13,
            "/*/*/InfisicalIdentityAuthenticationFamilyTests/OriginalAuthenticationCanaryRequiresOwnedProjectRole" => 13,
            "/*/*/InfisicalIdentityAuthenticationFamilyTests/OriginalOrganizationUserListRequiresUniqueMembershipIds" => 4,
            "/*/*/InfisicalDatabaseFamilyTests/OriginalPostgresDeleteRequiresProjectWideIdAbsence" => 3,
            "/*/*/InfisicalDatabaseFamilyTests/OriginalProjectConnectionListsRejectValidUnexpectedRows" => 4,
            "/*/*/InfisicalGovernanceFamilyTests/GatewayCleanupRequiresAcknowledgedIdentity" => 9,
            "/*/*/InfisicalGovernanceFamilyTests/AuditCleanupRequiresAcknowledgedScope" => 6,
            "/*/*/InfisicalAuditObserverTests/(AuditChannelBindsOwnedScopeEventAndCleanupWithoutRetainingSelectedTokens|SubstitutedAuditEventOrCleanupCannotBecomeMeasurement|AuditCleanupRejectsUnsupportedContractBeforeSetupToken)" => 13,
            "/*/*/AzureRestoreInventoryTests/RestoreDoesNotDeleteSourceWithoutExactAcknowledgedSeedInventory" => 8,
            "/*/*/AzureRoleFixtureReleaseTests/FailedReleaseDoesNotMaskPrimaryRolePrepareFailure" => 3,
            "/*/*/AzureNotificationFixtureReleaseTests/OriginalPreparationFailureReleasesOnlyOriginalSelector" => 10,
            "/*/*/AzureNotificationFixtureReleaseTests/OriginalHandlerRequiresClosedDrainedExactOwnedAbsence" => 16,
            "/*/*/InfisicalImportPolicyFamilyTests/ImportedGroupOrderDistinguishesEnvironmentsSharingAPath" => 2,
            "/*/*/InfisicalImportPolicyFamilyTests/FolderCleanupRequiresOwnedDescendants" => 24,
            "/*/*/InfisicalProjectFamilyTests/ProjectProjectionsRequireBoundRolesAndIds" => 13,
            "/*/*/InfisicalImportPolicyFamilyTests/ValidationCleanupNeverReplaysAnUnsettledRuleDeletion" => 5,
            "/*/*/InfisicalProjectFamilyTests/UncertainRemovalCannotReplayDuringCleanup" => 2,
            "/*/*/InfisicalProjectFamilyTests/OriginalOrganizationGroupSetupRequiresAcknowledgedOwnership" => 8,
            "/*/*/InfisicalProjectFamilyTests/PermanentMembershipRequiresOnlyTheSelectedRole" => 10,
            "/*/*/InfisicalProjectFamilyTests/OriginalProjectTemplateRequiresAcknowledgedOwnership" => 8,
            "/*/*/InfisicalProjectFamilyTests/(OrganizationGroupOwnershipRequiresParentTopology|OrganizationGroupOwnershipNativeShapeUsesBearerContextAndScopedCleanup)" => 14,
            "/*/*/InfisicalImportPolicyFamilyTests/SelectedValidationInventoryRequiresCompleteAndDistinctRules" => 8,
            "/*/*/InfisicalAuthenticationFamilyTests/RevocationRequiresUnaffectedRuntimeAccess" => 10,
            "/*/*/InfisicalGovernanceFamilyTests/GenericAuditSetterRequiresIndependentEvent" => 12,
            "/*/*/InfisicalIdentityAuthenticationFamilyTests/KubernetesAttachInterruptionRequiresConstructibleRequest" => 11,
            "/*/*/InfisicalPermissionFamilyTests/TemporalPrivilegeCleanupRequiresSettledOwnedAttempt" => 39,
            "/*/*/AzureRecoveryPreflightTests/LifecycleCleanupRequiresSettledOwnedVersions" => 25,
            "/*/*/InfisicalStaticFamilyTests/BulkCreatePersonalInterruptionRequiresAReachableSendBoundary" => 8,
            "/*/*/InfisicalStaticFamilyTests/BulkCleanupRequiresEveryOriginalItemToSettle" => 35,
            "/*/*/InfisicalStaticFamilyTests/AppliedBulkResultRequiresARealTransition" => 3,
            "/*/*/InfisicalBulkAuxiliaryEffectTests/IneligibleBulkRecoveryCannotAuthorizeStorageRemovalOrDropRegistration" => 3,
            "/*/*/InfisicalBulkAuxiliaryEffectTests/RejectedBulkRecoveryRetainsPrimaryDiagnosisAndOwnedStorage" => 3,
            "/*/*/InfisicalBulkAuxiliaryEffectTests/NativeBulkAuxiliaryChecksScopeBeforeProtectedBaselineOpen" => 5,
            "/*/*/InfisicalBulkAuxiliaryEffectTests/ChangedBulkStateAfterRecoveryInvalidatesReleaseAtRemoval" => 2,
            "/*/*/InfisicalBulkAuxiliaryEffectTests/BulkRecoveryCannotRewriteSettledFactsOrContradictReceipt" => 6,
            "/*/*/InfisicalBulkAuxiliaryEffectTests/FormerDestructiveBulkCloseCannotRemoveOwnedStorage" => 1,
            "/*/*/InfisicalBulkAuxiliaryEffectTests/DirectBulkRecoveryAndReleaseHttpBoundariesEnforceSingleUse" => 1,
            "/*/*/InfisicalBulkAuxiliaryEffectTests/IndependentStoragePermissionAndTerminalFaultsCannotPass" => 18,
            "/*/*/InfisicalBulkAuxiliaryEffectTests/HostRejectsUnboundDirectInjectedSourceEvidence" => 10,
            "/*/*/InfisicalStaticFamilyTests/ImportedReadRetainsSourceUntilDestinationRemovalIsConfirmed" => 10,
            "/*/*/InfisicalStaticFamilyTests/(StaticChangeRequiresOriginalReceiptAndSettledApproval|LostWriteCannotSelectUnchangedMaterialAsProof|StaticMutationRequiresIndependentStateAndOwnedCleanup)" => 56,
            "/*/*/InfisicalGovernanceFamilyTests/FiniteShareDeliveryRespectsCapWithInjectedObserver" => 10,
            "/*/*/InfisicalShareObserverTests/FiniteShareRejectsMissingOrFalseExhaustion" => 34,
            "/*/*/InfisicalImportPolicyFamilyTests/DestinationContractGapStaysUnavailableAfterActualSdkObservation" => 8,
            "/*/*/InfisicalStaticFamilyTests/(PinnedReadRetainsUnsettledSetupWithoutReplay|PortableReadSelectsExactVersionResolutionAndSource|ReadStillRequiresIndependentStateAcrossDispatchBoundaries|ScopedInspectionDistinguishesSelectedMetadataFromIncompleteListing|InventoryRequiresFullIndependentStateAndDownstreamAccess|NativeReadRequiresQualifiedRevisionAndIndependentExactScope|NativeInventoryRequiresIndependentRevisionsAndExpectedCoverage)" => 108,
            "/*/*/AzurePropertyCleanupTests/PropertyCleanupRequiresSettledOwnedVersions" => 16,
            "/*/*/InfisicalLifecycleFamilyTests/DynamicCleanupRequiresAcknowledgedDefinitionIdentity" => 4,
            "/*/*/InfisicalLifecycleFamilyTests/LifecycleFolderCleanupPreservesPendingDiagnosis" => 4,
            "/*/*/InfisicalLifecycleFamilyTests/LifecycleFolderCleanupRequiresVerifiedIdentityAndExactAbsence" => 6,
            "/*/*/InfisicalLifecycleFamilyTests/DefaultDatabaseRotationFixtureRejectsIndependentMismatchAndFailedCleanup" => 14,
            "/*/*/InfisicalLifecycleFamilyTests/DefaultDatabaseRotationFixtureUsesTypedManagementAndRemovesOwnedConfiguration" => 3,
            "/*/*/InfisicalLifecycleFamilyTests/RegisteredDefaultRotationPreservesDiagnosisOnBackendCleanup" => 4,
            "/*/*/InfisicalLifecycleFamilyTests/LegacyGetTokenCancellationRequiresTheDeclaredSessionState" => 12,
            "/*/*/InfisicalAuthenticationIssuanceOriginalTests/DeniedProofPacketMustMatchBeforeFixtureSetup" => 2,
            "/*/*/InfisicalAuthenticationIssuanceOriginalTests/PendingRecoveryCannotAuthorizeIssuanceRemoval" => 2,
            "/*/*/InfisicalAuthenticationIssuanceOriginalTests/RejectedIssuanceRecoveryRetainsPrimaryDiagnosisAndOriginalLogin" => 3,
            "/*/*/InfisicalAuthenticationIssuanceOriginalTests/NativeAuthenticationIssuanceChecksScopeBeforeCapabilityBearingReserve" => 5,
            "/*/*/InfisicalAuthenticationIssuanceTests/IneligibleIssuanceRecoveryDoesNotIssueDestructiveAuthority" => 7,
            "/*/*/InfisicalAuthenticationIssuanceTests/ChangedIssuanceStateAfterRecoveryInvalidatesReleaseAtRemoval" => 2,
            "/*/*/InfisicalAuthenticationIssuanceTests/IssuanceRecoveryCannotRewriteSettledFactsOrContradictReceipt" => 7,
            "/*/*/InfisicalAuthenticationIssuanceTests/FormerDestructiveIssuanceCloseCannotReleaseAnOpenedRoot" => 1,
            "/*/*/InfisicalAuthenticationIssuanceTests/DirectIssuanceRecoveryAndReleaseHttpBoundariesEnforceSingleUse" => 1,
            "/*/*/InfisicalAuthenticationIssuanceCalibrationTests/PrivateSourceRejectsRebindingOrReplayBeforeProviderDispatch" => 6,
            "/*/*/InfisicalAuthenticationFamilyTests/RevocationRequiresExactlyOneIssuedInventoryRow" => 2,
            "/*/*/InfisicalAuthenticationFamilyTests/UniversalLoginAdmitsCoordinatesBeforeFixtureSetup" => 12,
            "/*/*/InfisicalIdentityAuthenticationFamilyTests/CloudAttachInterruptionRequiresConstructibleRequest" => 11,
            "/*/*/InfisicalIdentityAuthenticationFamilyTests/SpiffeAttachInterruptionRequiresConstructibleRequest" => 14,
            "/*/*/InfisicalSpiffeRefreshGateTests/RejectedSpiffeRecoveryRetainsPrimaryDiagnosisAndOwnedResources" => 4,
            "/*/*/InfisicalSpiffeRefreshGateTests/ForeignSpiffeIngressCannotAuthorizeCacheRemovalOrDropRegistration" => 1,
            "/*/*/InfisicalSpiffeRefreshGateTests/NativeSpiffeRefreshChecksScopeBeforeCapabilityBearingOpen" => 5,
            "/*/*/InfisicalSpiffeRefreshGateTests/ChangedSpiffeStateAfterRecoveryInvalidatesReleaseAtRemoval" => 2,
            "/*/*/InfisicalSpiffeRefreshGateTests/SpiffeRecoveryCannotRewriteSettledFactsOrContradictReceipt" => 5,
            "/*/*/InfisicalSpiffeRefreshSourceTests/FenceRejectsLateSameIdentityIngressAndCannotHideItInCleanup" => 1,
            "/*/*/InfisicalSpiffeRefreshSourceTests/FormerDestructiveSpiffeCloseCannotRemoveOwnedCacheOrTokens" => 1,
            "/*/*/InfisicalSpiffeRefreshSourceTests/DirectSpiffeRecoveryAndReleaseHttpBoundariesEnforceSingleUse" => 1,
            "/*/*/InfisicalSpiffeRefreshSourceTests/LostSourceReplyStillClosesRootWithoutReplay" => 2,
            "/*/*/InfisicalProjectFamilyTests/CleanupRejectsAProjectIdSubstitutedUnderTheOwnedSlug" => 1,
            "/*/*/InfisicalWorkloadTransitionEffectTests/IneligibleWorkloadRecoveryCannotAuthorizeResourceRemovalOrDropRegistration" => 5,
            "/*/*/InfisicalWorkloadTransitionEffectTests/RejectedWorkloadRecoveryRetainsPrimaryDiagnosisAndOwnedResources" => 2,
            "/*/*/InfisicalWorkloadTransitionEffectTests/NativeWorkloadTransitionChecksScopeBeforeCapabilityBearingReserve" => 5,
            "/*/*/InfisicalWorkloadTransitionEffectTests/ChangedWorkloadStateAfterRecoveryInvalidatesReleaseAtRemoval" => 2,
            "/*/*/InfisicalWorkloadTransitionEffectTests/WorkloadRecoveryCannotRewriteSettledFactsOrContradictReceipt" => 5,
            "/*/*/InfisicalWorkloadTransitionSourceTests/FormerDestructiveWorkloadCloseCannotRemoveOwnedResources" => 1,
            "/*/*/InfisicalWorkloadTransitionSourceTests/DirectWorkloadRecoveryAndReleaseHttpBoundariesEnforceSingleUse" => 1,
            "/*/*/InfisicalWorkloadTransitionSourceTests/CollisionRecoveryCannotCloseAnotherOwnedRoot" => 1,
            "/*/*/InfisicalWorkloadTransitionSourceTests/OriginalRootCloseDrainsPreenrolledIssuerWithoutOpenReply" => 1,
            "/*/*/InfisicalWorkloadTransitionGateTests/OriginalRoutesRejectIndependentCausalFaults" => 8,
            "/*/*/InfisicalImportPolicyFamilyTests/ValidationCleanupRequiresUnambiguousExactOwnedIdentity" => 7,
            "/*/*/InfisicalAuthTemplatePermissionEffectTests/IneligibleAuthTemplateRecoveryCannotAuthorizeResourceRemovalOrDropRegistration" => 2,
            "/*/*/InfisicalAuthTemplatePermissionEffectTests/RejectedAuthTemplateRecoveryRetainsPrimaryDiagnosisAndOwnedResources" => 2,
            "/*/*/InfisicalAuthTemplatePermissionEffectTests/NativeAuthTemplatePermissionChecksScopeBeforeCapabilityBearingReserve" => 5,
            "/*/*/InfisicalAuthTemplatePermissionEffectTests/ChangedAuthTemplateStateAfterRecoveryInvalidatesReleaseAtRemoval" => 2,
            "/*/*/InfisicalAuthTemplatePermissionEffectTests/AuthTemplateRecoveryCannotContradictLiveOriginalReceipt" => 1,
            "/*/*/InfisicalAuthTemplatePermissionEffectTests/PersistedStateNotMutationResponseDeterminesSuccess" => 12,
            "/*/*/InfisicalAuthTemplatePermissionSourceTests/FormerDestructiveAuthTemplateCloseCannotRemoveOwnedResources" => 1,
            "/*/*/InfisicalAuthTemplatePermissionSourceTests/DirectAuthTemplateRecoveryAndReleaseHttpBoundariesEnforceSingleUse" => 1,
            "/*/*/InfisicalAuthTemplatePermissionSourceTests/OriginalRootRecoversCanonicalResourcesWithoutAnyOpenResponse" => 2,
            "/*/*/InfisicalAuthTemplatePermissionSourceTests/CleanupFencesAndDrainsIssuerAdmittedBeforeLostOpen" => 1,
            "/*/*/InfisicalAuthTemplatePermissionOriginalTests/LostOriginalOutcomeReconcilesWithoutMutationReplay" => 4,
            "/*/*/InfisicalAuthenticationFamilyTests/IneligibleExpiryRecoveryCannotDestroyKeyOrDropRegistration" => 2,
            "/*/*/InfisicalAuthenticationFamilyTests/RejectedExpiryRecoveryAfterObserveFailureRetainsPrimaryDiagnosisAndRegistration" => 2,
            "/*/*/InfisicalAuthenticationExpiryObserverTests/FormerDestructiveExpiryCloseCannotDestroyKeyOrDropRegistration" => 1,
            "/*/*/InfisicalAuthenticationExpiryObserverTests/DirectExpiryRecoveryAndReleaseHttpBoundariesEnforceSingleUse" => 1,
            "/*/*/InfisicalAuthenticationExpiryObserverTests/ChangedExpiryStateAfterRecoveryInvalidatesReleaseAtRemoval" => 2,
            "/*/*/InfisicalAuthenticationExpiryObserverTests/CloseWindowFailureDoesNotMaskPrimaryCallbackException" => 1,
            "/*/*/InfisicalAuthenticationExpiryObserverTests/ExpiryRecoveryCannotContradictLiveLoginReceipt" => 1,
            "/*/*/InfisicalRotationMaterialTests/IneligibleMaterialRecoveryCannotRemoveOwnedResourcesOrDropRegistration" => 4,
            "/*/*/InfisicalRotationMaterialTests/RejectedMaterialRecoveryAfterReadFailureRetainsPrimaryDiagnosisAndResources" => 2,
            "/*/*/InfisicalRotationMaterialTests/FormerDestructiveMaterialCloseCannotRemoveOwnedResources" => 1,
            "/*/*/InfisicalRotationMaterialTests/DirectMaterialRecoveryAndReleaseHttpBoundariesEnforceSingleUse" => 1,
            "/*/*/InfisicalRotationMaterialTests/ChangedMaterialStateAfterRecoveryInvalidatesReleaseAtRemoval" => 3,
            "/*/*/InfisicalRotationMaterialTests/MaterialRecoveryCannotContradictObservedReadStatus" => 1,
            "/*/*/InfisicalSqlInputEffectTests/IneligibleSqlRecoveryCannotRemoveRootOrDropRegistration" => 4,
            "/*/*/InfisicalSqlInputEffectTests/RejectedSqlRecoveryAfterObserveFailureRetainsPrimaryDiagnosisAndRoot" => 2,
            "/*/*/InfisicalSqlInputEffectTests/FormerDestructiveSqlCloseCannotRemoveOwnedRoot" => 1,
            "/*/*/InfisicalSqlInputEffectTests/DirectSqlRecoveryAndReleaseHttpBoundariesEnforceSingleUse" => 1,
            "/*/*/InfisicalSqlInputEffectTests/ChangedSqlStateAfterRecoveryInvalidatesReleaseAtRemoval" => 2,
            "/*/*/InfisicalSqlInputObserverTests/SqlRecoveryCannotContradictLiveMutationReceipt" => 1,
            "/*/*/InfisicalNonSqlInputEffectTests/IneligibleNonSqlRecoveryCannotRemoveRootOrDropRegistration" => 4,
            "/*/*/InfisicalNonSqlInputEffectTests/RejectedNonSqlRecoveryAfterObserveFailureRetainsPrimaryDiagnosisAndRoot" => 2,
            "/*/*/InfisicalNonSqlInputEffectTests/FormerDestructiveNonSqlCloseCannotRemoveOwnedRoot" => 1,
            "/*/*/InfisicalNonSqlInputEffectTests/DirectNonSqlRecoveryAndReleaseHttpBoundariesEnforceSingleUse" => 1,
            "/*/*/InfisicalNonSqlInputEffectTests/ChangedNonSqlStateAfterRecoveryInvalidatesReleaseAtRemoval" => 2,
            "/*/*/InfisicalNonSqlInputObserverTests/NonSqlRecoveryCannotContradictLiveMutationReceipt" => 1,
            _ => null
        };
        if (floor is { } minimum)
        {
            VerificationHost exact = Verification.Hosts.Single(host => host.Filter == filter);
            await Assert.That(exact.Minimum).IsEqualTo(minimum);
            VerificationHost[] weakened = Verification.Hosts.Select(host => host == exact
                ? host with { Minimum = minimum - 1 }
                : host).ToArray();
            await Assert.That(() => Verification.ValidateCoverage(fixture.Root, weakened)).Throws<ReleaseException>();
        }
    }

    [Test]
    [Arguments("LocalProfileAdmissionTests", 131)]
    [Arguments("LocalNativeProofTests", 105)]
    [Arguments("LocalProfileFunctionalAdmissionTests", 96)]
    [Arguments("LocalProfileUpdateWitnessTests", 3)]
    [Arguments("RuntimeHardeningAdmissionTests", 110)]
    [Arguments("EnterpriseHardeningAdmissionTests", 10)]
    public async Task OfflineInfisicalProofRejectsOneTestDiscoveryFloor(string suite, int minimum)
    {
        using var fixture = new Repository();
        string filter = $"/*/*/{suite}/*";
        VerificationHost selected = Verification.Hosts.Single(host => host.Name == "SecretKit.Infisical.Conformance.Tests" &&
            host.Lane == "offline-conformance" && host.Filter == filter);
        VerificationHost[] weakened = Verification.Hosts.Select(host => host == selected
            ? host with { Minimum = 1 }
            : host).ToArray();

        await Assert.That(() => Verification.ValidateCoverage(fixture.Root, weakened)).Throws<ReleaseException>();
        await Assert.That(selected.Minimum).IsEqualTo(minimum);
    }

    [Test]
    [Arguments("SecretKit.AzureKeyVault.Conformance.Tests", "ExactInventoryRegistersEveryAzureCase")]
    [Arguments("SecretKit.Infisical.Conformance.Tests", "ExactInventoryRegistersEveryInfisicalCase")]
    public async Task OfflineRegistrationSelectionCannotIncludeTheNativeGate(string host, string test)
    {
        using var fixture = new Repository();
        string filter = $"/*/*/NativeInfrastructureTests/{test}";
        var exact = Verification.Hosts.SingleOrDefault(item =>
            item.Name == host && item.Lane == "offline-conformance" && item.Filter == filter);
        await Assert.That(exact).IsNotNull();
        VerificationHost[] broadened = Verification.Hosts.Select(item => item == exact
            ? item with { Filter = "/*/*/NativeInfrastructureTests/*" }
            : item).ToArray();

        await Assert.That(() => Verification.ValidateCoverage(fixture.Root, broadened)).Throws<ReleaseException>();
    }

    [Test]
    [Arguments("IdentityMembershipRequiresActualRuntimeAccess", 7)]
    [Arguments("GroupMembershipScenariosUseIndependentGroupAndPrincipalState", 11)]
    [Arguments("UserMembershipBindsSelectedPrincipalAndDownstreamRead", 5)]
    [Arguments("MixedPrincipalsMeasureBothMembershipsAndFreshAccess", 10)]
    [Arguments("OriginalProjectInviteObservesExactExplicitViewer", 5)]
    [Arguments("DuplicateProjectMembershipsCannotCertifyInventory", 1)]
    public async Task OfflineProjectMembershipSelectionRequiresExactMethodAndFloor(string method, int minimum)
    {
        using var fixture = new Repository();
        const string host = "SecretKit.Infisical.Conformance.Tests";
        const string family = "/*/*/InfisicalProjectFamilyTests/";
        VerificationHost[] lane = Verification.Hosts.Where(item => item.Lane == "offline-conformance" &&
            item.Name == host && item.Filter == family + method).ToArray();
        await Assert.That(lane.Select(item => item.Minimum).ToArray()).IsEquivalentTo([minimum]);

        VerificationHost exact = lane.Single();
        VerificationHost[] broadened = Verification.Hosts.Select(item => item == exact
            ? item with { Filter = family + "*" }
            : item).ToArray();
        await Assert.That(() => Verification.ValidateCoverage(fixture.Root, broadened)).Throws<ReleaseException>();
    }

    [Test]
    public async Task MissingHostsFailWithoutPreventingIndependentHostResults()
    {
        using var fixture = new Repository();
        fixture.CopyHost(name: "SecretKit.ProviderContract.Tests", original: "SecretKit.Core.Tests");

        (int exit, string output) = await fixture.Run("ordinary");

        Console.WriteLine(output);
        await Assert.That(exit).IsEqualTo(1);
        await Assert.That(output.Contains("verification-result:SecretKit.Core.Tests:missing",
            StringComparison.Ordinal)).IsTrue();
        await Assert.That(output.Contains("verification-result:SecretKit.ProviderContract.Tests:0",
            StringComparison.Ordinal)).IsTrue();
    }

    [Test]
    public async Task AddedSolutionTestHostFailsCoverageBeforeLaunchingChildren()
    {
        using var fixture = new Repository();
        fixture.AddHost("Unassigned.Tests");

        (int exit, string output) = await fixture.Run("ordinary");

        await Assert.That(exit).IsEqualTo(1);
        await Assert.That(output.Contains("verification-host-coverage", StringComparison.Ordinal)).IsTrue();
        await Assert.That(output.Contains("verification-result:", StringComparison.Ordinal)).IsFalse();
    }

    [Test]
    public async Task SafeConformanceSelectionsRejectRealZeroDiscoveryAndContinue()
    {
        using var fixture = new Repository();
        fixture.CopyHost(name: "SecretKit.Infisical.Conformance.Tests", original: "SecretKit.Core.Tests");
        fixture.CopyHost(name: "SecretKit.AzureKeyVault.Conformance.Tests", original: "SecretKit.Core.Tests");

        (int exit, string output) = await fixture.Run("offline-conformance");
        await Assert.That(exit).IsEqualTo(1);
        await Assert.That(output.Contains("verification-result:", StringComparison.Ordinal)).IsFalse();
        foreach (string provider in new[] { "Infisical", "AzureKeyVault" })
            await Assert.That(output.Contains(
                $"verification-blocked:SecretKit.{provider}.Conformance.Tests:verification-host-identity",
                StringComparison.Ordinal)).IsTrue();
    }

    [Test]
    public async Task TrustedInertHostStillEnforcesTheRealMinimum()
    {
        string assembly = Path.Combine(Repository.Source, "tests", "SecretKit.Core.Tests", "bin",
            "Release", "net10.0", "SecretKit.Core.Tests.dll");
        int exit = await Verification.RunProcessAsync(Repository.Source,
            [assembly, "--treenode-filter", "/*/*/CoreMutationTests/NoSuchOfflineControl",
             "--minimum-expected-tests", "1", "--zero-tests-policy", "strict"]);
        await Assert.That(exit).IsEqualTo(9);
    }

    [Test]
    [Arguments("malformed")]
    [Arguments("unknown-version")]
    [Arguments("extra-method")]
    [Arguments("extra-argument")]
    [Arguments("duplicate")]
    [Arguments("missing")]
    [Arguments("wrong-suite")]
    [Arguments("wrong-assembly")]
    [Arguments("wrong-namespace")]
    [Arguments("wrong-uid")]
    [Arguments("same-total")]
    [Arguments("duplicate-property")]
    public async Task LateDiscoveryFailureBlocksEveryBody(string fault)
    {
        var good = new VerificationHost(Name: "Controlled", Lane: "offline-conformance", Filter: "/*/*/Suite/Reviewed");
        var late = good with { Filter = "/*/*/Suite/*" };
        const string row = """
            {"uid":"stable","displayName":"Reviewed","type":{"assemblyFullName":"Controlled, Version=1.0.0.0",
            "namespace":"Controlled","typeName":"Suite","methodName":"Reviewed"}}
            """;
        const string template = """{"schemaVersion":1,"tests":[ROW]}""";
        string valid = template.Replace(oldValue: "ROW", newValue: row, StringComparison.Ordinal);
        string bad = fault switch
        {
            "malformed" => "{",
            "unknown-version" => valid.Replace(oldValue: "Version\":1", newValue: "Version\":2", StringComparison.Ordinal),
            "extra-method" => template.Replace(oldValue: "ROW", newValue: row + "," + row.Replace(oldValue: "stable", newValue: "new", StringComparison.Ordinal)
                .Replace(oldValue: "Reviewed", newValue: "Unreviewed", StringComparison.Ordinal), StringComparison.Ordinal),
            "extra-argument" => template.Replace(oldValue: "ROW", newValue: row + "," + row.Replace(oldValue: "stable", newValue: "new", StringComparison.Ordinal),
                StringComparison.Ordinal),
            "duplicate" => template.Replace(oldValue: "ROW", newValue: row + "," + row, StringComparison.Ordinal),
            "missing" => template.Replace(oldValue: "ROW", newValue: "", StringComparison.Ordinal),
            "wrong-suite" => valid.Replace(oldValue: "Suite", newValue: "Substitute", StringComparison.Ordinal),
            "wrong-assembly" => valid.Replace(oldValue: "Controlled,", newValue: "Other,", StringComparison.Ordinal),
            "wrong-namespace" => valid.Replace(oldValue: ":\"Controlled\"", newValue: ":\"Other\"", StringComparison.Ordinal),
            "wrong-uid" => valid.Replace(oldValue: "stable", newValue: "swapped", StringComparison.Ordinal),
            "same-total" => valid.Replace(oldValue: "methodName\":\"Reviewed", newValue: "methodName\":\"Different", StringComparison.Ordinal),
            "duplicate-property" => valid.Replace(oldValue: "\"stable\"", newValue: "\"hidden\",\"uid\":\"stable\"", StringComparison.Ordinal),
            _ => throw new InvalidOperationException()
        };
        VerificationHost[] rules = [good, late];
        string digest = Manifest.Hash(Encoding.UTF8.GetBytes("Suite\tReviewed\tc3RhYmxl\n"));
        var policy = rules.ToDictionary(keySelector: SelectionValidation.Key, elementSelector: _ => digest);
        int bodies = 0;
        SelectionValidation.Validate(good, Encoding.UTF8.GetBytes(valid), digest);
        await Assert.That(() => SelectionValidation.RunApprovedAsync(rules,
            (rule, _) => Task.FromResult(Encoding.UTF8.GetBytes(rule == good ? valid : bad)),
            (_, _) => { Interlocked.Increment(ref bodies); return Task.CompletedTask; },
            () => { }, policy, CancellationToken.None)).Throws<ReleaseException>();
        await Assert.That(bodies).IsEqualTo(0);
    }

    [Test]
    public async Task ChangedDependencyAtTheSamePathRevokesTheWholeAdmission()
    {
        using var fixture = new Repository();
        const string host = "SecretKit.Core.Tests";
        fixture.CopyHost(name: host, original: host);
        fixture.CopyOfflineInputs();
        using var snapshot = new OfflineSnapshot(source: fixture.Root, host);
        var rule = new VerificationHost(Name: host, Lane: "offline-conformance", Filter: "/*/*/Suite/*");
        const string json = """
            {"schemaVersion":1,"tests":[{"uid":"stable","type":{"assemblyFullName":"SecretKit.Core.Tests, Version=1.0.0.0",
            "namespace":"SecretKit.Core.Tests","typeName":"Suite","methodName":"Reviewed"}}]}
            """;
        var policy = new Dictionary<string, string>
        {
            [SelectionValidation.Key(rule)] = Manifest.Hash(Encoding.UTF8.GetBytes("Suite\tReviewed\tc3RhYmxl\n"))
        };
        int bodies = 0;
        await Assert.That(() => SelectionValidation.RunApprovedAsync([rule], (_, _) =>
        {
            string dependency = Path.Combine(fixture.Root, Path.GetDirectoryName(snapshot.AssemblyPath)!, "SecretKit.Core.dll");
            File.AppendAllText(path: dependency, contents: "changed");
            return Task.FromResult(Encoding.UTF8.GetBytes(json));
        }, (_, _) => { Interlocked.Increment(ref bodies); return Task.CompletedTask; },
            snapshot.Verify, policy, CancellationToken.None)).Throws<ReleaseException>();
        await Assert.That(bodies).IsEqualTo(0);
    }

    [Test]
    public async Task FailedHostAllowsAnIndependentTrustedHostToReport()
    {
        const string host = "SecretKit.Core.Tests";
        const string method = "IncompleteDispatchCannotConsumeOrSettleEvidence";
        var rule = new VerificationHost(Name: host, Lane: "offline-conformance", Filter: "/*/*/CoreMutationTests/" + method);
        string uid = Convert.ToBase64String(Encoding.UTF8.GetBytes($"{host}.CoreMutationTests.1.1.{method}.1.1.0"));
        var policy = new Dictionary<string, string>
        {
            [SelectionValidation.Key(rule)] = Manifest.Hash(Encoding.UTF8.GetBytes($"CoreMutationTests\t{method}\t{uid}\n"))
        };
        using var log = new StringWriter();
        int exit = await Verification.RunOfflineAsync(Repository.Source, [rule with { Name = "Missing.Tests" }, rule],
            policy, log, CancellationToken.None);
        await Assert.That(exit).IsEqualTo(1);
        await Assert.That(log.ToString().Contains("verification-blocked:Missing.Tests:", StringComparison.Ordinal)).IsTrue();
        if (OperatingSystem.IsLinux() && File.Exists("/usr/bin/bwrap"))
            await Assert.That(log.ToString().Contains($"verification-result:{host}:0:", StringComparison.Ordinal)).IsTrue();
        else
            await Assert.That(log.ToString().Contains($"verification-blocked:{host}:", StringComparison.Ordinal)).IsTrue();
    }

    [Test]
    [Arguments(true)]
    [Arguments(false)]
    public async Task IsolatedOfflineInvocationHasNoAmbientAuthority(bool discovery)
    {
        using var snapshot = new OfflineSnapshot(source: Repository.Source, host: "SecretKit.Core.Tests");
        var rule = new VerificationHost(Name: "SecretKit.Core.Tests", Lane: "offline-conformance", Filter: "/*/*/Suite/*");
        if (!OperatingSystem.IsLinux() || !File.Exists("/usr/bin/bwrap"))
        {
            await Assert.That(() => OfflineProcess.StartInfo(snapshot, rule, discovery)).Throws<ReleaseException>();
            return;
        }
        ProcessStartInfo start = OfflineProcess.StartInfo(snapshot, rule, discovery);
        start.Environment["DOTNET_STARTUP_HOOKS"] = "synthetic-hook";
        start.Environment["AZURE_CONFIG_DIR"] = "synthetic-profile";
        start.Environment["SECRETKIT_CANDIDATE_VERSION"] = "synthetic-setting";
        OfflineProcess.SetEnvironment(start);
        await Assert.That(start.Environment.ContainsKey("DOTNET_STARTUP_HOOKS")).IsFalse();
        await Assert.That(start.Environment.ContainsKey("AZURE_CONFIG_DIR")).IsFalse();
        await Assert.That(start.Environment.ContainsKey("SECRETKIT_CANDIDATE_VERSION")).IsFalse();
        using var fixture = new Repository();
        File.WriteAllText(path: Path.Combine(fixture.Root, ".profile"), contents: "synthetic");
        while (start.ArgumentList[^1] != "/runtime/dotnet") start.ArgumentList.RemoveAt(start.ArgumentList.Count - 1);
        start.ArgumentList.RemoveAt(start.ArgumentList.Count - 1);
        start.ArgumentList.Add("/bin/sh");
        start.ArgumentList.Add("-c");
        start.ArgumentList.Add("""
            test "$HOME" = /tmp && test ! -f "$1/.profile" && test ! -e /app/.env &&
            test ! -w /app/SecretKit.slnx && test -w /tmp && test -d /proc/self &&
            test -z "$AZURE_CONFIG_DIR$SECRETKIT_CANDIDATE_VERSION$DOTNET_STARTUP_HOOKS" &&
            grep -q 'lo:' /proc/net/dev && ! grep -q 'eth' /proc/net/dev
            """);
        start.ArgumentList.Add("probe");
        start.ArgumentList.Add(fixture.Root);
        var result = await OfflineProcess.RunAsync(start, TimeSpan.FromSeconds(10), CancellationToken.None);
        await Assert.That(result.Exit).IsEqualTo(0);
    }

    [Test]
    [Arguments("stdout")]
    [Arguments("stderr")]
    [Arguments("timeout")]
    [Arguments("cancel")]
    public async Task UnboundedChildrenCannotOutliveDiscovery(string fault)
    {
        if (!OperatingSystem.IsLinux())
        {
            using var cancelled = new CancellationTokenSource();
            cancelled.Cancel();
            await Assert.That(() => OfflineProcess.RunAsync(new ProcessStartInfo(), TimeSpan.FromSeconds(1), cancelled.Token))
                .Throws<OperationCanceledException>();
            return;
        }
        var start = new ProcessStartInfo("/bin/sh")
        {
            RedirectStandardInput = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            UseShellExecute = false
        };
        start.Environment.Clear();
        start.ArgumentList.Add("-c");
        start.ArgumentList.Add(fault switch
        {
            "stdout" => "yes",
            "stderr" => "yes >&2",
            _ => "cat /dev/zero >/dev/null"
        });
        using var cancellation = new CancellationTokenSource();
        if (fault == "cancel")
        {
            cancellation.CancelAfter(TimeSpan.FromMilliseconds(100));
            await Assert.That(() => OfflineProcess.RunAsync(start, TimeSpan.FromMinutes(1), cancellation.Token))
                .Throws<OperationCanceledException>();
        }
        else
        {
            TimeSpan limit = fault == "timeout" ? TimeSpan.FromMilliseconds(100) : TimeSpan.FromSeconds(15);
            await Assert.That(() => OfflineProcess.RunAsync(start, limit, cancellation.Token)).Throws<ReleaseException>();
        }
    }


    [Test]
    public async Task IncompletePostPackInputsFailBeforeLaunchingChildren()
    {
        using var fixture = new Repository();

        (int exit, string output) = await fixture.Run("post-pack", fixture.Root);

        await Assert.That(exit).IsEqualTo(1);
        await Assert.That(output.Contains("verification-result:", StringComparison.Ordinal)).IsFalse();
    }

    internal sealed class Repository : IDisposable
    {
        internal string Root { get; } = Path.Combine(Path.GetTempPath(),
            "secretkit-verification-" + Guid.NewGuid().ToString("N"));
        internal static string Source
        {
            get
            {
                DirectoryInfo? directory = new(AppContext.BaseDirectory);
                while (directory is not null && !File.Exists(Path.Combine(directory.FullName, "SecretKit.slnx")))
                    directory = directory.Parent;
                return directory?.FullName ?? throw new InvalidOperationException("Repository unavailable.");
            }
        }

        internal Repository()
        {
            Directory.CreateDirectory(Root);
            File.Copy(sourceFileName: Path.Combine(Source, "SecretKit.slnx"), destFileName: Path.Combine(Root, "SecretKit.slnx"));
            File.Copy(sourceFileName: Path.Combine(Source, "SecretKit.Conformance.slnx"), destFileName: Path.Combine(Root, "SecretKit.Conformance.slnx"));
            foreach (string solution in new[] { "SecretKit.slnx", "SecretKit.Conformance.slnx" })
                foreach (XElement project in XDocument.Load(Path.Combine(Source, solution)).Descendants("Project"))
                {
                    string relative = project.Attribute("Path")!.Value;
                    string destination = Path.Combine(Root, relative);
                    Directory.CreateDirectory(Path.GetDirectoryName(destination)!);
                    File.Copy(sourceFileName: Path.Combine(Source, relative), destFileName: destination, overwrite: true);
                }
        }

        internal void CopyOfflineInputs()
        {
            string[] files =
            [
                "docs/internal/local/infisical-runtime.json",
                "docs/internal/compatibility/enterprise-hardening-profile.json",
                "docs/internal/releases/admission/infisical.json",
                "docs/internal/releases/admission/azure-key-vault.json"
            ];
            foreach (string relative in files)
            {
                string destination = Path.Combine(Root, relative);
                Directory.CreateDirectory(Path.GetDirectoryName(destination)!);
                File.Copy(sourceFileName: Path.Combine(Source, relative), destFileName: destination);
            }
        }

        internal void AddHost(string name)
        {
            string path = $"tests/{name}/{name}.csproj";
            Directory.CreateDirectory(Path.Combine(Root, "tests", name));
            File.WriteAllText(path: Path.Combine(Root, path),
                contents: "<Project><PropertyGroup><IsTestProject>true</IsTestProject></PropertyGroup></Project>");
            XDocument solution = XDocument.Load(Path.Combine(Root, "SecretKit.slnx"));
            solution.Root!.Add(new XElement("Project", new XAttribute("Path", path)));
            solution.Save(Path.Combine(Root, "SecretKit.slnx"));
        }

        internal void CopyHost(string name, string original)
        {
            string source = Path.Combine(Source, "tests", original, "bin", "Release", "net10.0");
            string destination = Path.Combine(Root, "tests", name, "bin", "Release", "net10.0");
            Directory.CreateDirectory(destination);
            foreach (string file in Directory.GetFiles(source))
                File.Copy(sourceFileName: file, destFileName: Path.Combine(destination, Path.GetFileName(file)));
            if (name == original) return;
            foreach (string extension in new[] { ".dll", ".deps.json", ".runtimeconfig.json" })
                File.Copy(sourceFileName: Path.Combine(source, original + extension), destFileName: Path.Combine(destination, name + extension));
            string intermediate = Path.Combine(Root, "tests", name, "obj");
            Directory.CreateDirectory(intermediate);
            File.Copy(sourceFileName: Path.Combine(Source, "tests", original, "obj", "project.assets.json"),
                destFileName: Path.Combine(intermediate, "project.assets.json"));
        }

        internal Task<(int Exit, string Output)> Run(params string[] arguments) =>
            Run(TimeSpan.FromMinutes(2), arguments);

        internal async Task<(int Exit, string Output)> Run(TimeSpan budget, params string[] arguments)
        {
            string assembly = typeof(VerificationTests).Assembly.Location;
            var start = new ProcessStartInfo("dotnet")
            {
                WorkingDirectory = Root,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                UseShellExecute = false
            };
            foreach (string argument in new[] { "exec", "--runtimeconfig",
                Path.ChangeExtension(path: assembly, extension: ".runtimeconfig.json"), "--depsfile",
                Path.ChangeExtension(path: assembly, extension: ".deps.json"), typeof(Program).Assembly.Location,
                "verification" }.Concat(arguments))
                start.ArgumentList.Add(argument);
            foreach (string key in start.Environment.Keys.Where(key =>
                key.StartsWith("SECRETKIT_", StringComparison.Ordinal)).ToArray())
                start.Environment.Remove(key);
            // Ordinary execution must neither need nor consume a candidate.
            start.Environment["SECRETKIT_CANDIDATE_DIRECTORY"] = "unselected";
            using var deadline = new CancellationTokenSource(budget);
            using Process process = Process.Start(start)!;
            Task<string> stdout = process.StandardOutput.ReadToEndAsync(deadline.Token);
            Task<string> stderr = process.StandardError.ReadToEndAsync(deadline.Token);
            try
            {
                await process.WaitForExitAsync(deadline.Token);
                return (process.ExitCode, await stdout + await stderr);
            }
            finally
            {
                if (!process.HasExited) process.Kill(entireProcessTree: true);
            }
        }

        public void Dispose() => Directory.Delete(Root, recursive: true);
    }
}
