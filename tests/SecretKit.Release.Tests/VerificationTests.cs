using System.Diagnostics;
using System.Xml.Linq;
using SecretKit.Release;

namespace SecretKit.Release.Tests;

public sealed class VerificationTests
{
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
    public async Task PublicInstallRejectsMissingExplicitSelectorsBeforeChildren()
    {
        using var fixture = new Repository();
        await Assert.That(() => Verification.RunAsync(fixture.Root, "public-install",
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
    [Arguments("/*/*/InfisicalPermissionFamilyTests/OrganizationRoleAccessDoesNotEstablishRuntimePrincipal")]
    [Arguments("/*/*/InfisicalMemberPermissionEffectTests/EachOrganizationReadNeedsItsOwnIngressRequest")]
    [Arguments("/*/*/InfisicalGroupPermissionEffectTests/DeniedOrganizationGroupCreatesCannotReuseAnIngressRequest")]
    [Arguments("/*/*/InfisicalRolePermissionEffectTests/DeniedOrganizationRoleCreatesCannotReuseAnIngressRequest")]
    [Arguments("/*/*/InfisicalRolePermissionEffectTests/FullPersistedRoleCannotBeReplacedByMetadataEcho")]
    [Arguments("/*/*/InfisicalGatewayPatchEffectTests/DirectInjectedEvidenceIsValidatedByHost")]
    [Arguments("/*/*/InfisicalProxyPatchEffectTests/OriginalProxyCleanupRequiresSettlementDeleteAcknowledgmentAndTerminalInventory")]
    [Arguments("/*/*/InfisicalSqlRotationPatchTests/UnsettledWorkOrBorrowedDamageCannotBeForceCleaned")]
    [Arguments("/*/*/InfisicalSqlRotationPatchCalibrationTests/PublicManagementSeamCalibratesSeparatePersistenceMaterialBackendAndJobJournals")]
    [Arguments("/*/*/InfisicalAuditPermissionEffectTests/UnclaimedSignedReadIngressCannotCertifyAuditPermission")]
    [Arguments("/*/*/InfisicalAuditPermissionEffectTests/SignedAccessSnapshotsMustPreservePriorDecisions")]
    [Arguments("/*/*/InfisicalAuditPermissionEffectTests/LostOriginalReceiptRemainsImmutableWithoutReplay")]
    [Arguments("/*/*/InfisicalGovernanceFamilyTests/LostShareCreateCannotSettleCleanupWithoutItsOriginalId")]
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
    [Arguments("/*/*/InfisicalSqlInputEffectTests/SqlSeedWithoutTerminalSettlementRetainsDefinitionAndFolder")]
    [Arguments("/*/*/InfisicalSqlInputEffectTests/SqlUpdateWithoutTerminalSettlementRetainsDefinitionLeaseAndFolder")]
    [Arguments("/*/*/InfisicalSqlInputEffectTests/SqlCleanupRequiresIndependentDefinitionAndLeaseAgreement")]
    [Arguments("/*/*/InfisicalSqlInputEffectTests/SqlCleanupRetainsDefinitionWhenLeaseRevocationIsUnconfirmed")]
    [Arguments("/*/*/InfisicalNonSqlInputEffectTests/UpdateWithoutTerminalSettlementRetainsOwnedDefinition")]
    [Arguments("/*/*/InfisicalNonSqlInputEffectTests/SeedWithoutTerminalSettlementRetainsOwnedDefinitionAndFolder")]
    [Arguments("/*/*/InfisicalNonSqlInputEffectTests/CleanupDoesNotDeleteAReplacementDefinitionAtAnOwnedName")]
    [Arguments("/*/*/InfisicalRotationMutationTests/ScheduledSettlementRejectsContradictoryGenerationAccounting")]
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
    [Arguments("/*/*/AzureVaultFixtureProvisionerTests/WebhookAppliesCumulativeEventLimitWithoutPublishingAnOverflowingBatch")]
    [Arguments("/*/*/AzureNotificationFixtureReleaseTests/NotificationObservationRequiresExactUnorderedTriggerMembership")]
    [Arguments("/*/*/AzureNotificationFixtureReleaseTests/InstalledNotificationRegistrationRefusesPopulatedFixtureSettings")]
    [Arguments("/*/*/AzureVaultFixtureProvisionerTests/SignedDeliveryRequiresBodyToMatchDeclaredLength")]
    [Arguments("/*/*/AzureManagementOperationNativeCaptureTests/NotificationWebhookAuthenticationNativePairRoundtrips")]
    [Arguments("/*/*/AzureManagementOperationNativeCaptureTests/NotificationWebhookAuthenticationNativeReadDoesNotSupplyMissingAuthority")]
    [Arguments("/*/*/AzureManagementOperationNativeCaptureTests/NotificationWebhookAuthenticationNativeReadReturnsActualFieldsNotRequestedPair")]
    [Arguments("/*/*/AzureNotificationFixtureReleaseTests/NotificationObservationRejectsEvidenceOutsideTheArmedWindow")]
    [Arguments("/*/*/AzureNotificationFixtureReleaseTests/MutationObservationRequiresEvidenceStrictlyAfterItsBaseline")]
    [Arguments("/*/*/AzureManagementFamilyTests/RemovedSubscriptionRequiresAnExclusionForEveryConfiguredEvent")]
    [Arguments("/*/*/AzureVaultFixtureProvisionerTests/StatusUnknownNotificationUpdateHistoricalFlushRetryClosesBeforeReleaseMeasurement")]
    [Arguments("/*/*/AzureVaultFixtureProvisionerTests/StatusUnknownNotificationUpdateIndependentHistoricalFlushRetryClosesBeforeReleaseMeasurement")]
    [Arguments("/*/*/AzureVaultFixtureProvisionerTests/StatusUnknownNotificationUpdateCancellationHistoricalFlushRetryClosesBeforeReleaseMeasurement")]
    [Arguments("/*/*/InfisicalIdentityFamilyTests/TemplateUnlinkRemovesAuthMethodFromExactIdentityReadback")]
    [Arguments("/*/*/AzurePropertyCleanupTests/RecoveryWitnessRequiresBothExactVersionsOrNeither")]
    [Arguments("/*/*/AzurePropertyCleanupTests/TagClearReportsEffectOnlyWithBothExactValues")]
    [Arguments("/*/*/AzurePropertyCleanupTests/LifecycleStatusCleanupRequiresCompleteActiveAbsence")]
    [Arguments("/*/*/AzurePropertyCleanupTests/DeleteStatusRequiresExactDeletedSecretEvidence")]
    [Arguments("/*/*/AzureRecoveryPreflightTests/SelectedRecoveryRequiresAnExactDeletedSeed")]
    [Arguments("/*/*/AzureBackupRestoreWitnessTests/RestoredVersionMatchesOnlyTheSelectedVaultAndSeededMetadata")]
    [Arguments("/*/*/AzureRestoreInventoryTests/RestoreRequiresCompleteInventoryOfTheExactDestinationSecret")]
    [Arguments("/*/*/AzureRestoreInventoryTests/RestoreRejectedBeforeDispatchDoesNotDeleteDestination")]
    [Arguments("/*/*/AzureRestoreInventoryTests/RestoreWithoutAnAcknowledgedResponseDoesNotDeleteDestination")]
    [Arguments("/*/*/AzureRestoreInventoryTests/RestoreDeniedByProviderDoesNotDeleteDestination")]
    [Arguments("/*/*/AzureRestoreInventoryTests/BackupWitnessCleansUpItsAcknowledgedSetupRestore")]
    [Arguments("/*/*/AzureRestoreInventoryTests/BackupWitnessWithLostSetupRestoreResponseDoesNotDeleteDestination")]
    [Arguments("/*/*/AzureRestoreInventoryTests/RestoreCleanupRequiresCompleteDestinationAbsence")]
    [Arguments("/*/*/AzureClientObserverCoordinatesTests/ExactReadRequiresIndependentObserverCoordinates")]
    [Arguments("/*/*/AzureClientObserverCoordinatesTests/InvalidSeedMustNotReturnSelectedMaterial")]
    [Arguments("/*/*/AzureClientObserverCoordinatesTests/VaultInventoryRequiresExactIndependentBaseIdentifiers")]
    [Arguments("/*/*/AzureAuditEffectValidationTests/DeadlineRequiresSelectedTriggerInExactQueryWindow")]
    [Arguments("/*/*/AzureVaultFixtureProvisionerTests/OriginalPurgeStatusRejectsObservationsBeforeTheBaseline")]
    [Arguments("/*/*/AzureVaultNotificationEffectValidationTests/SingleDeletedVaultRequiresExactIndependentMetadata")]
    [Arguments("/*/*/AzureManagementFamilyTests/WebhookEvidenceCannotReuseAnEventIdForDifferentTypes")]
    [Arguments("/*/*/AzureRoleEffectValidationTests/SuccessfulMutationPreservesUnrelatedAssignmentInventory")]
    [Arguments("/*/*/AzureRoleAdministrationCollectorTests/InjectedDeadlineIsBoundedWithoutSleepingOrPropagationPolling")]
    [Arguments("/*/*/AzureVaultAdministrationCollectorTests/DeferredTimerCannotExtendTheArmedMetadataWindow")]
    [Arguments("/*/*/AzureManagementOperationStatusCollectorTests/CredentialAcquisitionCannotExtendTheArmedStatusWindow")]
    [Arguments("/*/*/InfisicalStaticFamilyTests/AppliedUpdateRequiresChangedValueAndIndependentVersionAdvance")]
    [Arguments("/*/*/InfisicalImportPolicyFamilyTests/FolderDeletionRequiresOriginalIdAndNameToBeAbsent")]
    [Arguments("/*/*/InfisicalImportPolicyFamilyTests/ImportDeletionRequiresExactAbsenceAndEmptyOwnedDestination")]
    [Arguments("/*/*/InfisicalImportPolicyFamilyTests/DestinationContractGapStaysUnavailableAfterActualSdkObservation")]
    [Arguments("/*/*/InfisicalImportPolicyFamilyTests/SuccessfulImportDoesNotCertifyPrincipalsOrDeployedApiRevision")]
    [Arguments("/*/*/InfisicalImportPolicyFamilyTests/ImportEffectObservationRequiresExactIndependentSeedInventory")]
    [Arguments("/*/*/InfisicalImportPolicyFamilyTests/ImportEffectObservationRejectsAReplacementInThePostRemovalInventory")]
    [Arguments("/*/*/InfisicalImportPolicyFamilyTests/UnacknowledgedImportRemovalRequiresConfirmedDestinationCleanup")]
    [Arguments("/*/*/InfisicalImportPolicyFamilyTests/SelectedImportObservationRejectsContradictoryConfiguration")]
    [Arguments("/*/*/InfisicalStaticFamilyTests/BulkDeletionPreservesUnselectedSeed")]
    [Arguments("/*/*/InfisicalImportPolicyFamilyTests/ValidationDeletionRejectsASameNameReplacement")]
    [Arguments("/*/*/InfisicalImportPolicyFamilyTests/ExactEventBarriersRetainReceiptsAndNeverReplay")]
    [Arguments("/*/*/InfisicalStaticFamilyTests/PortableInventoryRequiresExpectedVersionsInBothLists")]
    [Arguments("/*/*/InfisicalLifecycleFamilyTests/DynamicDeletionRequiresOriginalIdToBeAbsentFromInventory")]
    [Arguments("/*/*/InfisicalAuthenticationFamilyTests/CanceledRevocationCannotPassFromAnUnfencedSnapshot")]
    [Arguments("/*/*/InfisicalGatewayInvocationTests/NativeHeartbeatMustWitnessThisInvocation")]
    [Arguments("/*/*/InfisicalGovernanceFamilyTests/LostGatewayCreationDoesNotAuthenticateAnUnboundGateway")]
    [Arguments("/*/*/(MetadataPermissionLifecycleTests|PermissionFixtureOwnerCleanupTests)/*")]
    [Arguments("/*/*/NativeInfrastructureTests/ExactInventoryRegistersEveryAzureCase")]
    [Arguments("/*/*/NativeInfrastructureTests/ExactInventoryRegistersEveryInfisicalCase")]
    public async Task EverySafeConformanceSelectionIsRequired(string filter)
    {
        using var fixture = new Repository();
        await Assert.That(Verification.Hosts.Count(host => host.Lane == "offline-conformance" &&
            host.Filter == filter)).IsEqualTo(1);
        VerificationHost[] omitted = Verification.Hosts.Where(host => host.Filter != filter).ToArray();

        await Assert.That(() => Verification.ValidateCoverage(fixture.Root, omitted)).Throws<ReleaseException>();
    }

    [Test]
    [Arguments("LocalProfileAdmissionTests", 120)]
    [Arguments("LocalNativeProofTests", 104)]
    [Arguments("LocalProfileFunctionalAdmissionTests", 96)]
    [Arguments("LocalProfileUpdateWitnessTests", 2)]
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
        fixture.CopyHost("SecretKit.ProviderContract.Tests", "SecretKit.Core.Tests");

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
        fixture.CopyHost("SecretKit.Infisical.Conformance.Tests", "SecretKit.Core.Tests");
        fixture.CopyHost("SecretKit.AzureKeyVault.Conformance.Tests", "SecretKit.Core.Tests");

        (int exit, string output) = await fixture.Run("offline-conformance");

        await Assert.That(exit).IsEqualTo(1);
        await Assert.That(output.Split('\n').Count(line =>
            line.StartsWith("verification-result:", StringComparison.Ordinal))).IsEqualTo(142);
        await Assert.That(output.Contains("verification-result:SecretKit.Infisical.Conformance.Tests:0",
            StringComparison.Ordinal)).IsFalse();
        await Assert.That(output.Contains("verification-result:SecretKit.AzureKeyVault.Conformance.Tests:0",
            StringComparison.Ordinal)).IsFalse();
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
            File.Copy(Path.Combine(Source, "SecretKit.slnx"), Path.Combine(Root, "SecretKit.slnx"));
            File.Copy(Path.Combine(Source, "SecretKit.Conformance.slnx"), Path.Combine(Root, "SecretKit.Conformance.slnx"));
            foreach (string solution in new[] { "SecretKit.slnx", "SecretKit.Conformance.slnx" })
                foreach (XElement project in XDocument.Load(Path.Combine(Source, solution)).Descendants("Project"))
                {
                    string relative = project.Attribute("Path")!.Value;
                    string destination = Path.Combine(Root, relative);
                    Directory.CreateDirectory(Path.GetDirectoryName(destination)!);
                    File.Copy(Path.Combine(Source, relative), destination, overwrite: true);
                }
        }

        internal void AddHost(string name)
        {
            string path = $"tests/{name}/{name}.csproj";
            Directory.CreateDirectory(Path.Combine(Root, "tests", name));
            File.WriteAllText(Path.Combine(Root, path),
                "<Project><PropertyGroup><IsTestProject>true</IsTestProject></PropertyGroup></Project>");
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
                File.Copy(file, Path.Combine(destination, Path.GetFileName(file)));
            foreach (string extension in new[] { ".dll", ".deps.json", ".runtimeconfig.json" })
                File.Copy(Path.Combine(source, original + extension), Path.Combine(destination, name + extension));
            string intermediate = Path.Combine(Root, "tests", name, "obj");
            Directory.CreateDirectory(intermediate);
            File.Copy(Path.Combine(Source, "tests", original, "obj", "project.assets.json"),
                Path.Combine(intermediate, "project.assets.json"));
        }

        internal async Task<(int Exit, string Output)> Run(params string[] arguments)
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
                Path.ChangeExtension(assembly, ".runtimeconfig.json"), "--depsfile",
                Path.ChangeExtension(assembly, ".deps.json"), typeof(Program).Assembly.Location,
                "verification" }.Concat(arguments))
                start.ArgumentList.Add(argument);
            foreach (string key in start.Environment.Keys.Where(key =>
                key.StartsWith("SECRETKIT_", StringComparison.Ordinal)).ToArray())
                start.Environment.Remove(key);
            // Ordinary execution must neither need nor consume a candidate.
            start.Environment["SECRETKIT_CANDIDATE_DIRECTORY"] = "unselected";
            using var deadline = new CancellationTokenSource(TimeSpan.FromMinutes(2));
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
