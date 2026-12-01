using System.Diagnostics;
using System.Globalization;
using System.Reflection.Metadata;
using System.Reflection.PortableExecutable;
using System.Xml.Linq;

namespace SecretKit.Release;

public sealed record VerificationHost(string Name, string Lane, string? Filter = null, int Minimum = 1);

public static class Verification
{
    public const string PublicInstallFilter =
        "/*/*/(PackageInstallTests|PackageSelectionTests|PlatformInstallTests|ArchitectureBoundaryTests)/*";

    public static IReadOnlyList<VerificationHost> Hosts { get; } = Array.AsReadOnly<VerificationHost>(
    [
        new("SecretKit.Core.Tests", "ordinary"),
        new("SecretKit.Infisical.Tests", "ordinary"),
        new("SecretKit.AzureKeyVault.Tests", "ordinary"),
        new("SecretKit.Consumer.Tests", "ordinary"),
        new("SecretKit.Assessment.Tests", "ordinary"),
        new("SecretKit.Configuration.Tests", "ordinary"),
        new("SecretKit.Hosting.Tests", "ordinary"),
        new("SecretKit.Infisical.Management.Tests", "ordinary"),
        new("SecretKit.AzureKeyVault.Management.Tests", "ordinary"),
        new("SecretKit.Release.Tests", "ordinary"),
        new("SecretKit.ProviderContract.Tests", "ordinary"),
        new("SecretKit.Package.Tests", "post-pack", Minimum: 127),
        new("SecretKit.Demo.Tests", "post-pack", Minimum: 67),
        new("SecretKit.Release.Tests", "post-pack"),
        new("SecretKit.Package.Tests", "public-install", PublicInstallFilter, 27),
        new("SecretKit.Infisical.Conformance.Tests", "offline-conformance", "/*/*/ProcessLifetimeTests/*", 3),
        new("SecretKit.Infisical.Conformance.Tests", "offline-conformance", "/*/*/OwnedSandboxTests/*", 11),
        new("SecretKit.AzureKeyVault.Conformance.Tests", "offline-conformance", "/*/*/AzureVaultFixtureProvisionerTests/*Delivery*", 1),
        new("SecretKit.AzureKeyVault.Conformance.Tests", "offline-conformance", "/*/*/AzureVaultFixtureProvisionerTests/Webhook*", 1),
        new("SecretKit.AzureKeyVault.Conformance.Tests", "offline-conformance", "/*/*/AzureVaultFixtureProvisionerTests/HostedWebhook*", 1),
        new("SecretKit.Infisical.Conformance.Tests", "offline-conformance", "/*/*/LocalProfileAdmissionTests/*", 120),
        new("SecretKit.Infisical.Conformance.Tests", "offline-conformance", "/*/*/LocalNativeProofTests/*", 104),
        new("SecretKit.Infisical.Conformance.Tests", "offline-conformance", "/*/*/LocalProfileFunctionalAdmissionTests/*", 96),
        new("SecretKit.Infisical.Conformance.Tests", "offline-conformance", "/*/*/LocalProfileUpdateWitnessTests/*", 2),
        new("SecretKit.Infisical.Conformance.Tests", "offline-conformance", "/*/*/InfisicalPeriodicRenewalGateTests/*"),
        new("SecretKit.Infisical.Conformance.Tests", "offline-conformance", "/*/*/InfisicalRotationCancellationAdmissionTests/*"),
        new("SecretKit.Infisical.Conformance.Tests", "offline-conformance", "/*/*/RuntimeHardeningAdmissionTests/*", 110),
        new("SecretKit.Infisical.Conformance.Tests", "offline-conformance", "/*/*/EnterpriseHardeningAdmissionTests/*", 10),
        new("SecretKit.Infisical.Conformance.Tests", "offline-conformance", "/*/*/PermissionFixtureHttpServerTests/*", 12),
        new("SecretKit.Infisical.Conformance.Tests", "offline-conformance",
            "/*/*/InfisicalAuthenticationFieldTransitionTests/SetupStoresTheIdentityNameFromAnExactUtf8Frame", 1),
        new("SecretKit.Infisical.Conformance.Tests", "offline-conformance",
            "/*/*/InfisicalAuthenticationFieldTransitionTests/SelectedFieldContrastsRejectNoOpsAndPreserveDeniedBaselines", 59),
        new("SecretKit.Infisical.Conformance.Tests", "offline-conformance",
            "/*/*/InfisicalAuthenticationFieldTransitionTests/OmittedLdapLockoutRequiresPreservationOfEnabledBaseline", 2),
        new("SecretKit.Infisical.Conformance.Tests", "offline-conformance",
            "/*/*/InfisicalAuthenticationFieldTransitionTests/OmittedLdapLockoutNumberRequiresPreservationOfSeed", 6),
        new("SecretKit.Infisical.Conformance.Tests", "offline-conformance",
            "/*/*/InfisicalAuthenticationFieldTransitionTests/OmittedLdapTokenPolicyRequiresPreservationOfSeed", 2),
        new("SecretKit.Infisical.Conformance.Tests", "offline-conformance",
            "/*/*/InfisicalAuthenticationFieldTransitionTests/InvalidTransitionWitnessCannotAdmit", 4),
        new("SecretKit.Infisical.Conformance.Tests", "offline-conformance",
            "/*/*/InfisicalAuthenticationFieldTransitionTests/UpdatedMetadataWithoutAuthenticationTransitionCannotAdmit"),
        new("SecretKit.Infisical.Conformance.Tests", "offline-conformance",
            "/*/*/InfisicalAuthenticationFieldTransitionTests/IssuedTokenPolicyMustFollowTheObservedConfiguration", 4),
        new("SecretKit.Infisical.Conformance.Tests", "offline-conformance",
            "/*/*/InfisicalIdentityAuthenticationFamilyTests/ConfigurationBoundariesObserveFreshResourcesAndNeverReplay", 5),
        new("SecretKit.Infisical.Conformance.Tests", "offline-conformance",
            "/*/*/InfisicalPermissionFamilyTests/OrganizationRoleAccessDoesNotEstablishRuntimePrincipal", 2),
        new("SecretKit.Infisical.Conformance.Tests", "offline-conformance",
            "/*/*/InfisicalMemberPermissionEffectTests/EachOrganizationReadNeedsItsOwnIngressRequest", 2),
        new("SecretKit.Infisical.Conformance.Tests", "offline-conformance",
            "/*/*/InfisicalGroupPermissionEffectTests/DeniedOrganizationGroupCreatesCannotReuseAnIngressRequest"),
        new("SecretKit.Infisical.Conformance.Tests", "offline-conformance",
            "/*/*/InfisicalRolePermissionEffectTests/DeniedOrganizationRoleCreatesCannotReuseAnIngressRequest"),
        new("SecretKit.Infisical.Conformance.Tests", "offline-conformance",
            "/*/*/InfisicalRolePermissionEffectTests/FullPersistedRoleCannotBeReplacedByMetadataEcho", 128),
        new("SecretKit.Infisical.Conformance.Tests", "offline-conformance",
            "/*/*/InfisicalGatewayPatchEffectTests/DirectInjectedEvidenceIsValidatedByHost", 9),
        new("SecretKit.Infisical.Conformance.Tests", "offline-conformance",
            "/*/*/InfisicalProxyPatchEffectTests/OriginalProxyCleanupRequiresSettlementDeleteAcknowledgmentAndTerminalInventory", 4),
        new("SecretKit.Infisical.Conformance.Tests", "offline-conformance",
            "/*/*/InfisicalSqlRotationPatchTests/UnsettledWorkOrBorrowedDamageCannotBeForceCleaned", 2),
        new("SecretKit.Infisical.Conformance.Tests", "offline-conformance",
            "/*/*/InfisicalSqlRotationPatchCalibrationTests/PublicManagementSeamCalibratesSeparatePersistenceMaterialBackendAndJobJournals", 3),
        new("SecretKit.Infisical.Conformance.Tests", "offline-conformance",
            "/*/*/InfisicalAuditPermissionEffectTests/UnclaimedSignedReadIngressCannotCertifyAuditPermission", 2),
        new("SecretKit.Infisical.Conformance.Tests", "offline-conformance",
            "/*/*/InfisicalAuditPermissionEffectTests/SignedAccessSnapshotsMustPreservePriorDecisions", 6),
        new("SecretKit.Infisical.Conformance.Tests", "offline-conformance",
            "/*/*/InfisicalAuditPermissionEffectTests/LostOriginalReceiptRemainsImmutableWithoutReplay", 16),
        new("SecretKit.Infisical.Conformance.Tests", "offline-conformance",
            "/*/*/InfisicalGovernanceFamilyTests/LostShareCreateCannotSettleCleanupWithoutItsOriginalId", 3),
        new("SecretKit.Infisical.Conformance.Tests", "offline-conformance",
            "/*/*/InfisicalShareObserverTests/FiniteShareRejectsMissingOrFalseExhaustion", 30),
        new("SecretKit.Infisical.Conformance.Tests", "offline-conformance",
            "/*/*/InfisicalShareObserverTests/ShareDeliveryPreservesExplicitFiniteOrUnlimitedMeasurements", 5),
        new("SecretKit.Infisical.Conformance.Tests", "offline-conformance",
            "/*/*/InfisicalGovernanceFamilyTests/FiniteShareDeliveryRespectsCapWithInjectedObserver", 6),
        new("SecretKit.Infisical.Conformance.Tests", "offline-conformance",
            "/*/*/InfisicalGovernanceFamilyTests/ShareDeliveryMustStartAtTheObservedAccessCount", 4),
        new("SecretKit.Infisical.Conformance.Tests", "offline-conformance",
            "/*/*/InfisicalLifecycleFamilyTests/RuntimeDefinitionCleanupRequiresClearedLeaseInventory", 9),
        new("SecretKit.Infisical.Conformance.Tests", "offline-conformance",
            "/*/*/InfisicalDynamicValidationWitnessTests/ValidationCleanupDoesNotDeleteDefinitionOrFolderWithoutLeaseInventory", 6),
        new("SecretKit.Infisical.Conformance.Tests", "offline-conformance",
            "/*/*/InfisicalDynamicValidationWitnessTests/ValidationCleanupRetainsDefinitionAndFolderAfterUncertainIssuance", 1),
        new("SecretKit.Infisical.Conformance.Tests", "offline-conformance",
            "/*/*/InfisicalDynamicValidationWitnessTests/ValidationCleanupRetainsFolderWhenSeedDispatchIsUnsettled", 2),
        new("SecretKit.Infisical.Conformance.Tests", "offline-conformance",
            "/*/*/InfisicalDynamicValidationWitnessTests/ValidationSeedCancellationRetainsFolderOnlyAfterDispatch", 2),
        new("SecretKit.Infisical.Conformance.Tests", "offline-conformance",
            "/*/*/InfisicalDynamicValidationWitnessTests/ValidationCleanupRetainsFolderWhenRuleRemovalIsUnconfirmed", 2),
        new("SecretKit.Infisical.Conformance.Tests", "offline-conformance",
            "/*/*/InfisicalRotationValidationWitnessTests/RotationValidationRetainsFolderWhenRotationRemovalIsUnconfirmed", 2),
        new("SecretKit.Infisical.Conformance.Tests", "offline-conformance",
            "/*/*/InfisicalRotationValidationWitnessTests/RotationValidationRetainsProviderRecordsAfterIndeterminateManualDispatch", 3),
        new("SecretKit.Infisical.Conformance.Tests", "offline-conformance",
            "/*/*/InfisicalRotationValidationWitnessTests/RotationValidationRetainsFolderAfterUnacknowledgedSeed", 3),
        new("SecretKit.Infisical.Conformance.Tests", "offline-conformance",
            "/*/*/InfisicalDynamicValidationWitnessTests/ValidationRuleCleanupRetainsFolderAfterUnacknowledgedSeed", 2),
        new("SecretKit.Infisical.Conformance.Tests", "offline-conformance",
            "/*/*/InfisicalGovernanceFamilyTests/CleanupNeverDeletesASubstitutedResourceId", 2),
        new("SecretKit.Infisical.Conformance.Tests", "offline-conformance",
            "/*/*/InfisicalGovernanceFamilyTests/ShareCleanupRequiresConfirmedOrganization", 4),
        new("SecretKit.Infisical.Conformance.Tests", "offline-conformance",
            "/*/*/InfisicalGovernanceFamilyTests/RenamedAcknowledgedShareCannotBeCertifiedAsCleaned", 4),
        new("SecretKit.Infisical.Conformance.Tests", "offline-conformance",
            "/*/*/InfisicalSqlInputEffectTests/SqlSeedWithoutTerminalSettlementRetainsDefinitionAndFolder", 2),
        new("SecretKit.Infisical.Conformance.Tests", "offline-conformance",
            "/*/*/InfisicalSqlInputEffectTests/SqlUpdateWithoutTerminalSettlementRetainsDefinitionLeaseAndFolder", 2),
        new("SecretKit.Infisical.Conformance.Tests", "offline-conformance",
            "/*/*/InfisicalSqlInputEffectTests/SqlCleanupRequiresIndependentDefinitionAndLeaseAgreement", 2),
        new("SecretKit.Infisical.Conformance.Tests", "offline-conformance",
            "/*/*/InfisicalSqlInputEffectTests/SqlCleanupRetainsDefinitionWhenLeaseRevocationIsUnconfirmed", 2),
        new("SecretKit.Infisical.Conformance.Tests", "offline-conformance",
            "/*/*/InfisicalNonSqlInputEffectTests/UpdateWithoutTerminalSettlementRetainsOwnedDefinition", 3),
        new("SecretKit.Infisical.Conformance.Tests", "offline-conformance",
            "/*/*/InfisicalNonSqlInputEffectTests/SeedWithoutTerminalSettlementRetainsOwnedDefinitionAndFolder", 1),
        new("SecretKit.Infisical.Conformance.Tests", "offline-conformance",
            "/*/*/InfisicalNonSqlInputEffectTests/CleanupDoesNotDeleteAReplacementDefinitionAtAnOwnedName", 1),
        new("SecretKit.Infisical.Conformance.Tests", "offline-conformance",
            "/*/*/InfisicalRotationMutationTests/ScheduledSettlementRejectsContradictoryGenerationAccounting", 3),
        new("SecretKit.Infisical.Conformance.Tests", "offline-conformance",
            "/*/*/InfisicalRotationMutationTests/OriginalReceiptDistinguishesBeforeSendCancellationFromPossibleCommit", 4),
        new("SecretKit.Infisical.Conformance.Tests", "offline-conformance",
            "/*/*/InfisicalRotationMutationTests/DeferredOriginalBackendWorkSettlesWithoutRedispatch", 3),
        new("SecretKit.Infisical.Conformance.Tests", "offline-conformance",
            "/*/*/InfisicalRotationMutationTests/UnknownReceiptRemainsUnknownAcrossOriginalTerminalOutcomes", 3),
        new("SecretKit.Infisical.Conformance.Tests", "offline-conformance",
            "/*/*/InfisicalRotationMutationTests/UnknownNonAppliedOriginalSeparatelyAccountsForPreexistingQueuedChange"),
        new("SecretKit.Infisical.Conformance.Tests", "offline-conformance",
            "/*/*/InfisicalRotationCredentialHistoryTests/TwoSdkRotationsRetainPreviousPairAndRejectOnlyTheOverwrittenPair", 3),
        new("SecretKit.Infisical.Conformance.Tests", "offline-conformance",
            "/*/*/InfisicalPeriodicRenewalTests/LostRenewalCertifiesExpiryAtButNotPastTheEstablishedCeiling", 8),
        new("SecretKit.Infisical.Conformance.Tests", "offline-conformance",
            "/*/*/InfisicalPeriodicRenewalTests/InterruptedAttemptCannotConsumeAnotherRequestEvent", 6),
        new("SecretKit.Infisical.Conformance.Tests", "offline-conformance",
            "/*/*/InfisicalPeriodicRenewalTests/SameCredentialRenewalCleansCopiesWithoutRevokingBorrowedRow", 1),
        new("SecretKit.Infisical.Conformance.Tests", "offline-conformance",
            "/*/*/InfisicalAuthenticationExpiryObserverTests/ConfiguredPolicyDoesNotReplaceCapturedResponseLifetime", 4),
        new("SecretKit.Infisical.Conformance.Tests", "offline-conformance",
            "/*/*/InfisicalAuthenticationExpiryObserverTests/LostReplyStillClosesOriginalAttemptAndDestroysKey", 4),
        new("SecretKit.Infisical.Conformance.Tests", "offline-conformance",
            "/*/*/InfisicalIdentityFamilyTests/TemplateUnlinkRemovesAuthMethodFromExactIdentityReadback", 1),
        new("SecretKit.Infisical.Conformance.Tests", "offline-conformance",
            "/*/*/(MetadataPermissionLifecycleTests|PermissionFixtureOwnerCleanupTests)/*", 2),
        new("SecretKit.AzureKeyVault.Conformance.Tests", "offline-conformance",
            "/*/*/AzurePropertyCleanupTests/RecoveryWitnessRequiresBothExactVersionsOrNeither", 9),
        new("SecretKit.AzureKeyVault.Conformance.Tests", "offline-conformance",
            "/*/*/AzurePropertyCleanupTests/TagClearReportsEffectOnlyWithBothExactValues", 2),
        new("SecretKit.AzureKeyVault.Conformance.Tests", "offline-conformance",
            "/*/*/AzureManagementFixtureReleaseTests/UnsupportedOriginalStatusDenialRefusesBeforeFixtureSetup", 6),
        new("SecretKit.AzureKeyVault.Conformance.Tests", "offline-conformance",
            "/*/*/AzureRuntimeFamilyTests/TagClearWitnessRequiresAnObservedBaselineAndPreservesUnselectedTags", 8),
        new("SecretKit.AzureKeyVault.Conformance.Tests", "offline-conformance",
            "/*/*/AzurePropertyCleanupTests/VersionPairRequiresTheCompleteObserverInventory", 6),
        new("SecretKit.AzureKeyVault.Conformance.Tests", "offline-conformance",
            "/*/*/AzureVaultFixtureProvisionerTests/WebhookDoesNotLinkReceiptAdmittedBeforeOriginalTriggerStarts", 1),
        new("SecretKit.AzureKeyVault.Conformance.Tests", "offline-conformance",
            "/*/*/AzureVaultFixtureProvisionerTests/NotificationOriginalTaskMustDrainAfterNativeAcknowledgement", 1),
        new("SecretKit.AzureKeyVault.Conformance.Tests", "offline-conformance",
            "/*/*/AzureVaultFixtureProvisionerTests/NotificationRawProofSurvivesOuterSdkCancellationButNotBeforeDrain", 1),
        new("SecretKit.AzureKeyVault.Conformance.Tests", "offline-conformance",
            "/*/*/AzureVaultFixtureProvisionerTests/NotificationDisposalJoinsEveryOriginalBorrower", 4),
        new("SecretKit.AzureKeyVault.Conformance.Tests", "offline-conformance",
            "/*/*/AzureVaultFixtureProvisionerTests/RejectedWebhookBatchDoesNotPublishItsValidPrefix", 1),
        new("SecretKit.AzureKeyVault.Conformance.Tests", "offline-conformance",
            "/*/*/AzureVaultFixtureProvisionerTests/WebhookAppliesCumulativeEventLimitWithoutPublishingAnOverflowingBatch", 2),
        new("SecretKit.AzureKeyVault.Conformance.Tests", "offline-conformance",
            "/*/*/AzureNotificationFixtureReleaseTests/NotificationObservationRequiresExactUnorderedTriggerMembership", 6),
        new("SecretKit.AzureKeyVault.Conformance.Tests", "offline-conformance",
            "/*/*/AzureNotificationFixtureReleaseTests/InstalledNotificationRegistrationRefusesPopulatedFixtureSettings", 2),
        new("SecretKit.AzureKeyVault.Conformance.Tests", "offline-conformance",
            "/*/*/AzureVaultFixtureProvisionerTests/SignedDeliveryRequiresBodyToMatchDeclaredLength", 3),
        new("SecretKit.AzureKeyVault.Conformance.Tests", "offline-conformance",
            "/*/*/AzureManagementOperationNativeCaptureTests/NotificationWebhookAuthenticationNativePairRoundtrips", 2),
        new("SecretKit.AzureKeyVault.Conformance.Tests", "offline-conformance",
            "/*/*/AzureManagementOperationNativeCaptureTests/NotificationWebhookAuthenticationNativeReadDoesNotSupplyMissingAuthority", 5),
        new("SecretKit.AzureKeyVault.Conformance.Tests", "offline-conformance",
            "/*/*/AzureManagementOperationNativeCaptureTests/NotificationWebhookAuthenticationNativeReadReturnsActualFieldsNotRequestedPair", 2),
        new("SecretKit.AzureKeyVault.Conformance.Tests", "offline-conformance",
            "/*/*/AzureNotificationFixtureReleaseTests/NotificationObservationRejectsEvidenceOutsideTheArmedWindow", 6),
        new("SecretKit.AzureKeyVault.Conformance.Tests", "offline-conformance",
            "/*/*/AzureNotificationFixtureReleaseTests/MutationObservationRequiresEvidenceStrictlyAfterItsBaseline", 7),
        new("SecretKit.AzureKeyVault.Conformance.Tests", "offline-conformance",
            "/*/*/AzureManagementFamilyTests/RemovedSubscriptionRequiresAnExclusionForEveryConfiguredEvent", 1),
        new("SecretKit.AzureKeyVault.Conformance.Tests", "offline-conformance",
            "/*/*/AzureVaultFixtureProvisionerTests/StatusUnknownNotificationUpdateHistoricalFlushRetryClosesBeforeReleaseMeasurement", 2),
        new("SecretKit.AzureKeyVault.Conformance.Tests", "offline-conformance",
            "/*/*/AzureVaultFixtureProvisionerTests/StatusUnknownNotificationUpdateIndependentHistoricalFlushRetryClosesBeforeReleaseMeasurement", 2),
        new("SecretKit.AzureKeyVault.Conformance.Tests", "offline-conformance",
            "/*/*/AzureVaultFixtureProvisionerTests/StatusUnknownNotificationUpdateCancellationHistoricalFlushRetryClosesBeforeReleaseMeasurement", 2),
        new("SecretKit.AzureKeyVault.Conformance.Tests", "offline-conformance",
            "/*/*/AzurePropertyCleanupTests/LifecycleStatusCleanupRequiresCompleteActiveAbsence", 4),
        new("SecretKit.AzureKeyVault.Conformance.Tests", "offline-conformance",
            "/*/*/AzurePropertyCleanupTests/DeleteStatusRequiresExactDeletedSecretEvidence", 8),
        new("SecretKit.AzureKeyVault.Conformance.Tests", "offline-conformance",
            "/*/*/AzureRecoveryPreflightTests/SelectedRecoveryRequiresAnExactDeletedSeed", 5),
        new("SecretKit.AzureKeyVault.Conformance.Tests", "offline-conformance",
            "/*/*/AzureBackupRestoreWitnessTests/RestoredVersionMatchesOnlyTheSelectedVaultAndSeededMetadata", 6),
        new("SecretKit.AzureKeyVault.Conformance.Tests", "offline-conformance",
            "/*/*/AzureRestoreInventoryTests/RestoreRequiresCompleteInventoryOfTheExactDestinationSecret", 10),
        new("SecretKit.AzureKeyVault.Conformance.Tests", "offline-conformance",
            "/*/*/AzureRestoreInventoryTests/RestoreRejectedBeforeDispatchDoesNotDeleteDestination", 2),
        new("SecretKit.AzureKeyVault.Conformance.Tests", "offline-conformance",
            "/*/*/AzureRestoreInventoryTests/RestoreWithoutAnAcknowledgedResponseDoesNotDeleteDestination", 2),
        new("SecretKit.AzureKeyVault.Conformance.Tests", "offline-conformance",
            "/*/*/AzureRestoreInventoryTests/RestoreDeniedByProviderDoesNotDeleteDestination", 1),
        new("SecretKit.AzureKeyVault.Conformance.Tests", "offline-conformance",
            "/*/*/AzureRestoreInventoryTests/BackupWitnessCleansUpItsAcknowledgedSetupRestore", 1),
        new("SecretKit.AzureKeyVault.Conformance.Tests", "offline-conformance",
            "/*/*/AzureRestoreInventoryTests/BackupWitnessWithLostSetupRestoreResponseDoesNotDeleteDestination", 1),
        new("SecretKit.AzureKeyVault.Conformance.Tests", "offline-conformance",
            "/*/*/AzureRestoreInventoryTests/RestoreCleanupRequiresCompleteDestinationAbsence", 2),
        new("SecretKit.AzureKeyVault.Conformance.Tests", "offline-conformance",
            "/*/*/AzureClientObserverCoordinatesTests/ExactReadRequiresIndependentObserverCoordinates", 6),
        new("SecretKit.AzureKeyVault.Conformance.Tests", "offline-conformance",
            "/*/*/AzureClientObserverCoordinatesTests/InvalidSeedMustNotReturnSelectedMaterial", 6),
        new("SecretKit.AzureKeyVault.Conformance.Tests", "offline-conformance",
            "/*/*/AzureClientObserverCoordinatesTests/VaultInventoryRequiresExactIndependentBaseIdentifiers", 5),
        new("SecretKit.AzureKeyVault.Conformance.Tests", "offline-conformance",
            "/*/*/AzureAuditEffectValidationTests/DeadlineRequiresSelectedTriggerInExactQueryWindow", 5),
        new("SecretKit.AzureKeyVault.Conformance.Tests", "offline-conformance",
            "/*/*/AzureVaultFixtureProvisionerTests/OriginalPurgeStatusRejectsObservationsBeforeTheBaseline", 2),
        new("SecretKit.AzureKeyVault.Conformance.Tests", "offline-conformance",
            "/*/*/AzureVaultNotificationEffectValidationTests/SingleDeletedVaultRequiresExactIndependentMetadata", 8),
        new("SecretKit.AzureKeyVault.Conformance.Tests", "offline-conformance",
            "/*/*/AzureManagementFamilyTests/WebhookEvidenceCannotReuseAnEventIdForDifferentTypes", 3),
        new("SecretKit.AzureKeyVault.Conformance.Tests", "offline-conformance",
            "/*/*/AzureRoleEffectValidationTests/SuccessfulMutationPreservesUnrelatedAssignmentInventory", 6),
        new("SecretKit.AzureKeyVault.Conformance.Tests", "offline-conformance",
            "/*/*/AzureRoleAdministrationCollectorTests/InjectedDeadlineIsBoundedWithoutSleepingOrPropagationPolling", 9),
        new("SecretKit.AzureKeyVault.Conformance.Tests", "offline-conformance",
            "/*/*/AzureVaultAdministrationCollectorTests/DeferredTimerCannotExtendTheArmedMetadataWindow", 6),
        new("SecretKit.AzureKeyVault.Conformance.Tests", "offline-conformance",
            "/*/*/AzureManagementOperationStatusCollectorTests/CredentialAcquisitionCannotExtendTheArmedStatusWindow", 6),
        new("SecretKit.Infisical.Conformance.Tests", "offline-conformance",
            "/*/*/InfisicalStaticFamilyTests/AppliedUpdateRequiresChangedValueAndIndependentVersionAdvance", 6),
        new("SecretKit.Infisical.Conformance.Tests", "offline-conformance",
            "/*/*/InfisicalImportPolicyFamilyTests/FolderDeletionRequiresOriginalIdAndNameToBeAbsent", 2),
        new("SecretKit.Infisical.Conformance.Tests", "offline-conformance",
            "/*/*/InfisicalImportPolicyFamilyTests/ImportDeletionRequiresExactAbsenceAndEmptyOwnedDestination", 3),
        new("SecretKit.Infisical.Conformance.Tests", "offline-conformance",
            "/*/*/InfisicalImportPolicyFamilyTests/DestinationContractGapStaysUnavailableAfterActualSdkObservation", 6),
        new("SecretKit.Infisical.Conformance.Tests", "offline-conformance",
            "/*/*/InfisicalImportPolicyFamilyTests/SuccessfulImportDoesNotCertifyPrincipalsOrDeployedApiRevision"),
        new("SecretKit.Infisical.Conformance.Tests", "offline-conformance",
            "/*/*/InfisicalImportPolicyFamilyTests/ImportEffectObservationRequiresExactIndependentSeedInventory", 3),
        new("SecretKit.Infisical.Conformance.Tests", "offline-conformance",
            "/*/*/InfisicalImportPolicyFamilyTests/ImportEffectObservationRejectsAReplacementInThePostRemovalInventory"),
        new("SecretKit.Infisical.Conformance.Tests", "offline-conformance",
            "/*/*/InfisicalImportPolicyFamilyTests/UnacknowledgedImportRemovalRequiresConfirmedDestinationCleanup", 3),
        new("SecretKit.Infisical.Conformance.Tests", "offline-conformance",
            "/*/*/InfisicalImportPolicyFamilyTests/SelectedImportObservationRejectsContradictoryConfiguration", 4),
        new("SecretKit.Infisical.Conformance.Tests", "offline-conformance",
            "/*/*/InfisicalStaticFamilyTests/BulkDeletionPreservesUnselectedSeed", 2),
        new("SecretKit.Infisical.Conformance.Tests", "offline-conformance",
            "/*/*/InfisicalImportPolicyFamilyTests/ValidationDeletionRejectsASameNameReplacement", 2),
        new("SecretKit.Infisical.Conformance.Tests", "offline-conformance",
            "/*/*/InfisicalImportPolicyFamilyTests/ExactEventBarriersRetainReceiptsAndNeverReplay", 6),
        new("SecretKit.Infisical.Conformance.Tests", "offline-conformance",
            "/*/*/InfisicalStaticFamilyTests/PortableInventoryRequiresExpectedVersionsInBothLists", 3),
        new("SecretKit.Infisical.Conformance.Tests", "offline-conformance",
            "/*/*/InfisicalLifecycleFamilyTests/DynamicDeletionRequiresOriginalIdToBeAbsentFromInventory", 2),
        new("SecretKit.Infisical.Conformance.Tests", "offline-conformance",
            "/*/*/InfisicalAuthenticationFamilyTests/CanceledRevocationCannotPassFromAnUnfencedSnapshot"),
        new("SecretKit.Infisical.Conformance.Tests", "offline-conformance",
            "/*/*/InfisicalGatewayInvocationTests/NativeHeartbeatMustWitnessThisInvocation", 19),
        new("SecretKit.Infisical.Conformance.Tests", "offline-conformance",
            "/*/*/InfisicalGovernanceFamilyTests/LostGatewayCreationDoesNotAuthenticateAnUnboundGateway"),
        new("SecretKit.Infisical.Conformance.Tests", "offline-conformance",
            "/*/*/InfisicalProjectFamilyTests/IdentityMembershipRequiresActualRuntimeAccess", 7),
        new("SecretKit.Infisical.Conformance.Tests", "offline-conformance",
            "/*/*/InfisicalProjectFamilyTests/GroupMembershipScenariosUseIndependentGroupAndPrincipalState", 11),
        new("SecretKit.Infisical.Conformance.Tests", "offline-conformance",
            "/*/*/InfisicalProjectFamilyTests/UserMembershipBindsSelectedPrincipalAndDownstreamRead", 5),
        new("SecretKit.Infisical.Conformance.Tests", "offline-conformance",
            "/*/*/InfisicalProjectFamilyTests/MixedPrincipalsMeasureBothMembershipsAndFreshAccess", 10),
        new("SecretKit.Infisical.Conformance.Tests", "offline-conformance",
            "/*/*/InfisicalProjectFamilyTests/DuplicateProjectMembershipsCannotCertifyInventory"),
        new("SecretKit.AzureKeyVault.Conformance.Tests", "offline-conformance",
            "/*/*/NativeInfrastructureTests/ExactInventoryRegistersEveryAzureCase"),
        new("SecretKit.Infisical.Conformance.Tests", "offline-conformance",
            "/*/*/NativeInfrastructureTests/ExactInventoryRegistersEveryInfisicalCase")
    ]);

    public static void ValidateCoverage(string source, IReadOnlyList<VerificationHost> hosts)
    {
        Manifest.ExactSet(hosts.Where(host => host.Lane != "offline-conformance").Select(host => host.Name).Distinct(),
            Discover("SecretKit.slnx"), "verification-host-coverage");
        Manifest.ExactSet(hosts.Where(host => host.Lane == "offline-conformance").Select(host => host.Name).Distinct(),
            Discover("SecretKit.Conformance.slnx"), "verification-conformance-host-coverage");
        // These selections are an offline safety boundary, independent of the
        // solution inventory. A whole conformance host is never an admissible lane.
        Manifest.ExactSet(hosts.Where(host => host.Lane == "offline-conformance")
            .Select(host => $"{host.Name}:{host.Filter}:{host.Minimum}"),
        [
            "SecretKit.Infisical.Conformance.Tests:/*/*/ProcessLifetimeTests/*:3",
            "SecretKit.Infisical.Conformance.Tests:/*/*/OwnedSandboxTests/*:11",
            "SecretKit.AzureKeyVault.Conformance.Tests:/*/*/AzureVaultFixtureProvisionerTests/*Delivery*:1",
            "SecretKit.AzureKeyVault.Conformance.Tests:/*/*/AzureVaultFixtureProvisionerTests/Webhook*:1",
            "SecretKit.AzureKeyVault.Conformance.Tests:/*/*/AzureVaultFixtureProvisionerTests/HostedWebhook*:1",
            "SecretKit.Infisical.Conformance.Tests:/*/*/LocalProfileAdmissionTests/*:120",
            "SecretKit.Infisical.Conformance.Tests:/*/*/LocalNativeProofTests/*:104",
            "SecretKit.Infisical.Conformance.Tests:/*/*/LocalProfileFunctionalAdmissionTests/*:96",
            "SecretKit.Infisical.Conformance.Tests:/*/*/LocalProfileUpdateWitnessTests/*:2",
            "SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalPeriodicRenewalGateTests/*:1",
            "SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalRotationCancellationAdmissionTests/*:1",
            "SecretKit.Infisical.Conformance.Tests:/*/*/RuntimeHardeningAdmissionTests/*:110",
            "SecretKit.Infisical.Conformance.Tests:/*/*/EnterpriseHardeningAdmissionTests/*:10",
            "SecretKit.Infisical.Conformance.Tests:/*/*/PermissionFixtureHttpServerTests/*:12",
            "SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalAuthenticationFieldTransitionTests/SetupStoresTheIdentityNameFromAnExactUtf8Frame:1",
            "SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalAuthenticationFieldTransitionTests/SelectedFieldContrastsRejectNoOpsAndPreserveDeniedBaselines:59",
            "SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalAuthenticationFieldTransitionTests/OmittedLdapLockoutRequiresPreservationOfEnabledBaseline:2",
            "SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalAuthenticationFieldTransitionTests/OmittedLdapLockoutNumberRequiresPreservationOfSeed:6",
            "SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalAuthenticationFieldTransitionTests/OmittedLdapTokenPolicyRequiresPreservationOfSeed:2",
            "SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalAuthenticationFieldTransitionTests/InvalidTransitionWitnessCannotAdmit:4",
            "SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalAuthenticationFieldTransitionTests/UpdatedMetadataWithoutAuthenticationTransitionCannotAdmit:1",
            "SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalAuthenticationFieldTransitionTests/IssuedTokenPolicyMustFollowTheObservedConfiguration:4",
            "SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalIdentityAuthenticationFamilyTests/ConfigurationBoundariesObserveFreshResourcesAndNeverReplay:5",
            "SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalPermissionFamilyTests/OrganizationRoleAccessDoesNotEstablishRuntimePrincipal:2",
            "SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalMemberPermissionEffectTests/EachOrganizationReadNeedsItsOwnIngressRequest:2",
            "SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalGroupPermissionEffectTests/DeniedOrganizationGroupCreatesCannotReuseAnIngressRequest:1",
            "SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalRolePermissionEffectTests/DeniedOrganizationRoleCreatesCannotReuseAnIngressRequest:1",
            "SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalRolePermissionEffectTests/FullPersistedRoleCannotBeReplacedByMetadataEcho:128",
            "SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalGatewayPatchEffectTests/DirectInjectedEvidenceIsValidatedByHost:9",
            "SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalProxyPatchEffectTests/OriginalProxyCleanupRequiresSettlementDeleteAcknowledgmentAndTerminalInventory:4",
            "SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalSqlRotationPatchTests/UnsettledWorkOrBorrowedDamageCannotBeForceCleaned:2",
            "SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalSqlRotationPatchCalibrationTests/PublicManagementSeamCalibratesSeparatePersistenceMaterialBackendAndJobJournals:3",
            "SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalAuditPermissionEffectTests/UnclaimedSignedReadIngressCannotCertifyAuditPermission:2",
            "SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalAuditPermissionEffectTests/SignedAccessSnapshotsMustPreservePriorDecisions:6",
            "SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalAuditPermissionEffectTests/LostOriginalReceiptRemainsImmutableWithoutReplay:16",
            "SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalGovernanceFamilyTests/LostShareCreateCannotSettleCleanupWithoutItsOriginalId:3",
            "SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalShareObserverTests/FiniteShareRejectsMissingOrFalseExhaustion:30",
            "SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalShareObserverTests/ShareDeliveryPreservesExplicitFiniteOrUnlimitedMeasurements:5",
            "SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalGovernanceFamilyTests/FiniteShareDeliveryRespectsCapWithInjectedObserver:6",
            "SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalGovernanceFamilyTests/ShareDeliveryMustStartAtTheObservedAccessCount:4",
            "SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalLifecycleFamilyTests/RuntimeDefinitionCleanupRequiresClearedLeaseInventory:9",
            "SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalDynamicValidationWitnessTests/ValidationCleanupDoesNotDeleteDefinitionOrFolderWithoutLeaseInventory:6",
            "SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalDynamicValidationWitnessTests/ValidationCleanupRetainsDefinitionAndFolderAfterUncertainIssuance:1",
            "SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalDynamicValidationWitnessTests/ValidationCleanupRetainsFolderWhenSeedDispatchIsUnsettled:2",
            "SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalDynamicValidationWitnessTests/ValidationSeedCancellationRetainsFolderOnlyAfterDispatch:2",
            "SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalDynamicValidationWitnessTests/ValidationCleanupRetainsFolderWhenRuleRemovalIsUnconfirmed:2",
            "SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalRotationValidationWitnessTests/RotationValidationRetainsFolderWhenRotationRemovalIsUnconfirmed:2",
            "SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalRotationValidationWitnessTests/RotationValidationRetainsProviderRecordsAfterIndeterminateManualDispatch:3",
            "SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalRotationValidationWitnessTests/RotationValidationRetainsFolderAfterUnacknowledgedSeed:3",
            "SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalDynamicValidationWitnessTests/ValidationRuleCleanupRetainsFolderAfterUnacknowledgedSeed:2",
            "SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalGovernanceFamilyTests/CleanupNeverDeletesASubstitutedResourceId:2",
            "SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalGovernanceFamilyTests/ShareCleanupRequiresConfirmedOrganization:4",
            "SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalGovernanceFamilyTests/RenamedAcknowledgedShareCannotBeCertifiedAsCleaned:4",
            "SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalSqlInputEffectTests/SqlSeedWithoutTerminalSettlementRetainsDefinitionAndFolder:2",
            "SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalSqlInputEffectTests/SqlUpdateWithoutTerminalSettlementRetainsDefinitionLeaseAndFolder:2",
            "SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalSqlInputEffectTests/SqlCleanupRequiresIndependentDefinitionAndLeaseAgreement:2",
            "SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalSqlInputEffectTests/SqlCleanupRetainsDefinitionWhenLeaseRevocationIsUnconfirmed:2",
            "SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalNonSqlInputEffectTests/UpdateWithoutTerminalSettlementRetainsOwnedDefinition:3",
            "SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalNonSqlInputEffectTests/SeedWithoutTerminalSettlementRetainsOwnedDefinitionAndFolder:1",
            "SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalNonSqlInputEffectTests/CleanupDoesNotDeleteAReplacementDefinitionAtAnOwnedName:1",
            "SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalRotationMutationTests/ScheduledSettlementRejectsContradictoryGenerationAccounting:3",
            "SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalRotationMutationTests/OriginalReceiptDistinguishesBeforeSendCancellationFromPossibleCommit:4",
            "SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalRotationMutationTests/DeferredOriginalBackendWorkSettlesWithoutRedispatch:3",
            "SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalRotationMutationTests/UnknownReceiptRemainsUnknownAcrossOriginalTerminalOutcomes:3",
            "SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalRotationMutationTests/UnknownNonAppliedOriginalSeparatelyAccountsForPreexistingQueuedChange:1",
            "SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalRotationCredentialHistoryTests/TwoSdkRotationsRetainPreviousPairAndRejectOnlyTheOverwrittenPair:3",
            "SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalPeriodicRenewalTests/LostRenewalCertifiesExpiryAtButNotPastTheEstablishedCeiling:8",
            "SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalPeriodicRenewalTests/InterruptedAttemptCannotConsumeAnotherRequestEvent:6",
            "SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalPeriodicRenewalTests/SameCredentialRenewalCleansCopiesWithoutRevokingBorrowedRow:1",
            "SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalAuthenticationExpiryObserverTests/ConfiguredPolicyDoesNotReplaceCapturedResponseLifetime:4",
            "SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalAuthenticationExpiryObserverTests/LostReplyStillClosesOriginalAttemptAndDestroysKey:4",
            "SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalIdentityFamilyTests/TemplateUnlinkRemovesAuthMethodFromExactIdentityReadback:1",
            "SecretKit.Infisical.Conformance.Tests:/*/*/(MetadataPermissionLifecycleTests|PermissionFixtureOwnerCleanupTests)/*:2",
            "SecretKit.AzureKeyVault.Conformance.Tests:/*/*/AzurePropertyCleanupTests/RecoveryWitnessRequiresBothExactVersionsOrNeither:9",
            "SecretKit.AzureKeyVault.Conformance.Tests:/*/*/AzurePropertyCleanupTests/TagClearReportsEffectOnlyWithBothExactValues:2",
            "SecretKit.AzureKeyVault.Conformance.Tests:/*/*/AzureManagementFixtureReleaseTests/UnsupportedOriginalStatusDenialRefusesBeforeFixtureSetup:6",
            "SecretKit.AzureKeyVault.Conformance.Tests:/*/*/AzureRuntimeFamilyTests/TagClearWitnessRequiresAnObservedBaselineAndPreservesUnselectedTags:8",
            "SecretKit.AzureKeyVault.Conformance.Tests:/*/*/AzurePropertyCleanupTests/VersionPairRequiresTheCompleteObserverInventory:6",
            "SecretKit.AzureKeyVault.Conformance.Tests:/*/*/AzureVaultFixtureProvisionerTests/WebhookDoesNotLinkReceiptAdmittedBeforeOriginalTriggerStarts:1",
            "SecretKit.AzureKeyVault.Conformance.Tests:/*/*/AzureVaultFixtureProvisionerTests/NotificationOriginalTaskMustDrainAfterNativeAcknowledgement:1",
            "SecretKit.AzureKeyVault.Conformance.Tests:/*/*/AzureVaultFixtureProvisionerTests/NotificationRawProofSurvivesOuterSdkCancellationButNotBeforeDrain:1",
            "SecretKit.AzureKeyVault.Conformance.Tests:/*/*/AzureVaultFixtureProvisionerTests/NotificationDisposalJoinsEveryOriginalBorrower:4",
            "SecretKit.AzureKeyVault.Conformance.Tests:/*/*/AzureVaultFixtureProvisionerTests/RejectedWebhookBatchDoesNotPublishItsValidPrefix:1",
            "SecretKit.AzureKeyVault.Conformance.Tests:/*/*/AzureVaultFixtureProvisionerTests/WebhookAppliesCumulativeEventLimitWithoutPublishingAnOverflowingBatch:2",
            "SecretKit.AzureKeyVault.Conformance.Tests:/*/*/AzureNotificationFixtureReleaseTests/NotificationObservationRequiresExactUnorderedTriggerMembership:6",
            "SecretKit.AzureKeyVault.Conformance.Tests:/*/*/AzureNotificationFixtureReleaseTests/InstalledNotificationRegistrationRefusesPopulatedFixtureSettings:2",
            "SecretKit.AzureKeyVault.Conformance.Tests:/*/*/AzureVaultFixtureProvisionerTests/SignedDeliveryRequiresBodyToMatchDeclaredLength:3",
            "SecretKit.AzureKeyVault.Conformance.Tests:/*/*/AzureManagementOperationNativeCaptureTests/NotificationWebhookAuthenticationNativePairRoundtrips:2",
            "SecretKit.AzureKeyVault.Conformance.Tests:/*/*/AzureManagementOperationNativeCaptureTests/NotificationWebhookAuthenticationNativeReadDoesNotSupplyMissingAuthority:5",
            "SecretKit.AzureKeyVault.Conformance.Tests:/*/*/AzureManagementOperationNativeCaptureTests/NotificationWebhookAuthenticationNativeReadReturnsActualFieldsNotRequestedPair:2",
            "SecretKit.AzureKeyVault.Conformance.Tests:/*/*/AzureNotificationFixtureReleaseTests/NotificationObservationRejectsEvidenceOutsideTheArmedWindow:6",
            "SecretKit.AzureKeyVault.Conformance.Tests:/*/*/AzureNotificationFixtureReleaseTests/MutationObservationRequiresEvidenceStrictlyAfterItsBaseline:7",
            "SecretKit.AzureKeyVault.Conformance.Tests:/*/*/AzureManagementFamilyTests/RemovedSubscriptionRequiresAnExclusionForEveryConfiguredEvent:1",
            "SecretKit.AzureKeyVault.Conformance.Tests:/*/*/AzureVaultFixtureProvisionerTests/StatusUnknownNotificationUpdateHistoricalFlushRetryClosesBeforeReleaseMeasurement:2",
            "SecretKit.AzureKeyVault.Conformance.Tests:/*/*/AzureVaultFixtureProvisionerTests/StatusUnknownNotificationUpdateIndependentHistoricalFlushRetryClosesBeforeReleaseMeasurement:2",
            "SecretKit.AzureKeyVault.Conformance.Tests:/*/*/AzureVaultFixtureProvisionerTests/StatusUnknownNotificationUpdateCancellationHistoricalFlushRetryClosesBeforeReleaseMeasurement:2",
            "SecretKit.AzureKeyVault.Conformance.Tests:/*/*/AzurePropertyCleanupTests/LifecycleStatusCleanupRequiresCompleteActiveAbsence:4",
            "SecretKit.AzureKeyVault.Conformance.Tests:/*/*/AzurePropertyCleanupTests/DeleteStatusRequiresExactDeletedSecretEvidence:8",
            "SecretKit.AzureKeyVault.Conformance.Tests:/*/*/AzureRecoveryPreflightTests/SelectedRecoveryRequiresAnExactDeletedSeed:5",
            "SecretKit.AzureKeyVault.Conformance.Tests:/*/*/AzureBackupRestoreWitnessTests/RestoredVersionMatchesOnlyTheSelectedVaultAndSeededMetadata:6",
            "SecretKit.AzureKeyVault.Conformance.Tests:/*/*/AzureRestoreInventoryTests/RestoreRequiresCompleteInventoryOfTheExactDestinationSecret:10",
            "SecretKit.AzureKeyVault.Conformance.Tests:/*/*/AzureRestoreInventoryTests/RestoreRejectedBeforeDispatchDoesNotDeleteDestination:2",
            "SecretKit.AzureKeyVault.Conformance.Tests:/*/*/AzureRestoreInventoryTests/RestoreWithoutAnAcknowledgedResponseDoesNotDeleteDestination:2",
            "SecretKit.AzureKeyVault.Conformance.Tests:/*/*/AzureRestoreInventoryTests/RestoreDeniedByProviderDoesNotDeleteDestination:1",
            "SecretKit.AzureKeyVault.Conformance.Tests:/*/*/AzureRestoreInventoryTests/BackupWitnessCleansUpItsAcknowledgedSetupRestore:1",
            "SecretKit.AzureKeyVault.Conformance.Tests:/*/*/AzureRestoreInventoryTests/BackupWitnessWithLostSetupRestoreResponseDoesNotDeleteDestination:1",
            "SecretKit.AzureKeyVault.Conformance.Tests:/*/*/AzureRestoreInventoryTests/RestoreCleanupRequiresCompleteDestinationAbsence:2",
            "SecretKit.AzureKeyVault.Conformance.Tests:/*/*/AzureClientObserverCoordinatesTests/ExactReadRequiresIndependentObserverCoordinates:6",
            "SecretKit.AzureKeyVault.Conformance.Tests:/*/*/AzureClientObserverCoordinatesTests/InvalidSeedMustNotReturnSelectedMaterial:6",
            "SecretKit.AzureKeyVault.Conformance.Tests:/*/*/AzureClientObserverCoordinatesTests/VaultInventoryRequiresExactIndependentBaseIdentifiers:5",
            "SecretKit.AzureKeyVault.Conformance.Tests:/*/*/AzureAuditEffectValidationTests/DeadlineRequiresSelectedTriggerInExactQueryWindow:5",
            "SecretKit.AzureKeyVault.Conformance.Tests:/*/*/AzureVaultFixtureProvisionerTests/OriginalPurgeStatusRejectsObservationsBeforeTheBaseline:2",
            "SecretKit.AzureKeyVault.Conformance.Tests:/*/*/AzureVaultNotificationEffectValidationTests/SingleDeletedVaultRequiresExactIndependentMetadata:8",
            "SecretKit.AzureKeyVault.Conformance.Tests:/*/*/AzureManagementFamilyTests/WebhookEvidenceCannotReuseAnEventIdForDifferentTypes:3",
            "SecretKit.AzureKeyVault.Conformance.Tests:/*/*/AzureRoleEffectValidationTests/SuccessfulMutationPreservesUnrelatedAssignmentInventory:6",
            "SecretKit.AzureKeyVault.Conformance.Tests:/*/*/AzureRoleAdministrationCollectorTests/InjectedDeadlineIsBoundedWithoutSleepingOrPropagationPolling:9",
            "SecretKit.AzureKeyVault.Conformance.Tests:/*/*/AzureVaultAdministrationCollectorTests/DeferredTimerCannotExtendTheArmedMetadataWindow:6",
            "SecretKit.AzureKeyVault.Conformance.Tests:/*/*/AzureManagementOperationStatusCollectorTests/CredentialAcquisitionCannotExtendTheArmedStatusWindow:6",
            "SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalStaticFamilyTests/AppliedUpdateRequiresChangedValueAndIndependentVersionAdvance:6",
            "SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalImportPolicyFamilyTests/FolderDeletionRequiresOriginalIdAndNameToBeAbsent:2",
            "SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalImportPolicyFamilyTests/ImportDeletionRequiresExactAbsenceAndEmptyOwnedDestination:3",
            "SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalImportPolicyFamilyTests/DestinationContractGapStaysUnavailableAfterActualSdkObservation:6",
            "SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalImportPolicyFamilyTests/SuccessfulImportDoesNotCertifyPrincipalsOrDeployedApiRevision:1",
            "SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalImportPolicyFamilyTests/ImportEffectObservationRequiresExactIndependentSeedInventory:3",
            "SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalImportPolicyFamilyTests/ImportEffectObservationRejectsAReplacementInThePostRemovalInventory:1",
            "SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalImportPolicyFamilyTests/UnacknowledgedImportRemovalRequiresConfirmedDestinationCleanup:3",
            "SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalImportPolicyFamilyTests/SelectedImportObservationRejectsContradictoryConfiguration:4",
            "SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalStaticFamilyTests/BulkDeletionPreservesUnselectedSeed:2",
            "SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalImportPolicyFamilyTests/ValidationDeletionRejectsASameNameReplacement:2",
            "SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalImportPolicyFamilyTests/ExactEventBarriersRetainReceiptsAndNeverReplay:6",
            "SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalStaticFamilyTests/PortableInventoryRequiresExpectedVersionsInBothLists:3",
            "SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalLifecycleFamilyTests/DynamicDeletionRequiresOriginalIdToBeAbsentFromInventory:2",
            "SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalAuthenticationFamilyTests/CanceledRevocationCannotPassFromAnUnfencedSnapshot:1",
            "SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalGatewayInvocationTests/NativeHeartbeatMustWitnessThisInvocation:19",
            "SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalGovernanceFamilyTests/LostGatewayCreationDoesNotAuthenticateAnUnboundGateway:1",
            "SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalProjectFamilyTests/IdentityMembershipRequiresActualRuntimeAccess:7",
            "SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalProjectFamilyTests/GroupMembershipScenariosUseIndependentGroupAndPrincipalState:11",
            "SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalProjectFamilyTests/UserMembershipBindsSelectedPrincipalAndDownstreamRead:5",
            "SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalProjectFamilyTests/MixedPrincipalsMeasureBothMembershipsAndFreshAccess:10",
            "SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalProjectFamilyTests/DuplicateProjectMembershipsCannotCertifyInventory:1",
            "SecretKit.AzureKeyVault.Conformance.Tests:/*/*/NativeInfrastructureTests/ExactInventoryRegistersEveryAzureCase:1",
            "SecretKit.Infisical.Conformance.Tests:/*/*/NativeInfrastructureTests/ExactInventoryRegistersEveryInfisicalCase:1"
        ], "verification-offline-coverage");

        IEnumerable<string> Discover(string solution)
        {
            foreach (XElement project in XDocument.Load(Path.Combine(source, solution)).Descendants("Project"))
            {
                string path = project.Attribute("Path")!.Value;
                XDocument definition = XDocument.Load(Path.Combine(source, path));
                if (definition.Descendants("IsTestProject").Any(element => element.Value == "true"))
                    yield return Path.GetFileNameWithoutExtension(path);
            }
        }
    }

    public static async Task<int> RunAsync(string source, string lane,
        IReadOnlyDictionary<string, string>? inputs = null)
    {
        source = Path.GetFullPath(source);
        Guard.Require(lane is "ordinary" or "post-pack" or "offline-conformance" or "public-install", "verification-lane");
        Guard.Require(lane != "post-pack" || inputs is not null, "verification-post-pack-inputs");
        if (lane == "public-install")
        {
            string[] selectors = ["SECRETKIT_CANDIDATE_DIRECTORY", "SECRETKIT_CANDIDATE_VERSION",
                "SECRETKIT_PLATFORM_OBSERVATION"];
            var selected = new Dictionary<string, string>(StringComparer.Ordinal);
            foreach (string selector in selectors)
            {
                string? value = inputs is null ? Environment.GetEnvironmentVariable(selector) :
                    inputs.GetValueOrDefault(selector);
                Guard.Require(!string.IsNullOrWhiteSpace(value), "verification-public-install-inputs");
                selected.Add(selector, value!);
            }
            Guard.Require(Path.IsPathFullyQualified(selected[selectors[0]]) &&
                Path.IsPathFullyQualified(selected[selectors[2]]), "verification-public-install-paths");
            CandidateInputs candidate = Candidate.ReadInputs(selected[selectors[0]]);
            Guard.Require(candidate.Manifest.Version == selected[selectors[1]], "verification-public-install-version");
            inputs = selected;
        }
        ValidateCoverage(source, Hosts);
        bool failed = false;
        foreach (VerificationHost host in Hosts.Where(host => host.Lane == lane))
        {
            string executable = Path.Combine(source, "tests", host.Name, "bin", "Release", "net10.0", host.Name + ".dll");
            if (!File.Exists(executable))
            {
                Console.WriteLine($"verification-result:{host.Name}:missing:{host.Filter}");
                failed = true;
                continue;
            }
            var arguments = new List<string> { executable, "--minimum-expected-tests",
                host.Minimum.ToString(CultureInfo.InvariantCulture), "--zero-tests-policy", "strict" };
            string? filter = host.Name == "SecretKit.Release.Tests" ? ReleaseFilter(executable, lane) : host.Filter;
            if (filter is not null)
                arguments.AddRange(["--treenode-filter", filter]);
            if (lane is "post-pack" or "public-install")
                arguments.AddRange(["--maximum-parallel-tests", "2"]);
            try
            {
                int exit = await RunProcessAsync(source, arguments, inputs);
                Console.WriteLine($"verification-result:{host.Name}:{exit}:{host.Filter}");
                failed |= exit != 0;
            }
            catch (Exception error) when (error is IOException or System.ComponentModel.Win32Exception)
            {
                Console.WriteLine($"verification-result:{host.Name}:launch-failed:{host.Filter}");
                failed = true;
            }
        }
        if (lane == "ordinary")
            foreach (string sample in new[] { "RuntimeConfiguration", "ProviderAssessment" })
            {
                string executable = Path.Combine(source, "samples", sample, "bin", "Release", "net10.0", sample + ".dll");
                if (!File.Exists(executable))
                {
                    Console.WriteLine($"verification-result:{sample}:missing");
                    failed = true;
                    continue;
                }
                try
                {
                    int exit = await RunProcessAsync(source, [executable]);
                    Console.WriteLine($"verification-result:{sample}:{exit}");
                    failed |= exit != 0;
                }
                catch (Exception error) when (error is IOException or System.ComponentModel.Win32Exception)
                {
                    Console.WriteLine($"verification-result:{sample}:launch-failed");
                    failed = true;
                }
            }
        return failed ? 1 : 0;
    }

    private static string ReleaseFilter(string executable, string lane)
    {
        using FileStream input = File.OpenRead(executable);
        using var image = new PEReader(input);
        MetadataReader metadata = image.GetMetadataReader();
        string[] classes = metadata.TypeDefinitions.Select(metadata.GetTypeDefinition)
            .Where(type => type.GetMethods().Any(method =>
                metadata.GetMethodDefinition(method).GetCustomAttributes().Any(attribute =>
                {
                    EntityHandle constructor = metadata.GetCustomAttribute(attribute).Constructor;
                    if (constructor.Kind != HandleKind.MemberReference) return false;
                    EntityHandle owner = metadata.GetMemberReference((MemberReferenceHandle)constructor).Parent;
                    return owner.Kind == HandleKind.TypeReference &&
                        metadata.GetString(metadata.GetTypeReference((TypeReferenceHandle)owner).Name) == "TestAttribute";
                })))
            .Select(type => metadata.GetString(type.Name)).Order(StringComparer.Ordinal).ToArray();
        string[] installed = ["ArchiveTests", "NativeObservationReportTests"];
        Guard.Require(installed.All(classes.Contains) && classes.Length > installed.Length, "verification-release-coverage");
        string[] selected = classes.Where(name => installed.Contains(name) == (lane == "post-pack")).ToArray();
        return "/*/*/(" + string.Join('|', selected) + ")/*";
    }

    internal static async Task<int> RunProcessAsync(string source, IEnumerable<string> arguments,
        IReadOnlyDictionary<string, string>? inputs = null)
    {
        var start = new ProcessStartInfo("dotnet")
        {
            WorkingDirectory = source,
            UseShellExecute = false
        };
        foreach (string argument in arguments) start.ArgumentList.Add(argument);
        foreach (string key in start.Environment.Keys.Where(key =>
            key.StartsWith("SECRETKIT_", StringComparison.Ordinal)).ToArray())
            start.Environment.Remove(key);
        start.Environment["MSBUILDTERMINALLOGGER"] = "off";
        if (inputs is not null)
            foreach ((string key, string value) in inputs) start.Environment[key] = value;
        using Process process = Process.Start(start) ?? throw new IOException("verification-launch");
        await process.WaitForExitAsync();
        return process.ExitCode;
    }
}
