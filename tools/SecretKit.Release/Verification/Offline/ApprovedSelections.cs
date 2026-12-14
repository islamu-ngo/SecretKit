namespace SecretKit.Release;

// Independent of the runner inputs. Each commitment binds an approved host/filter/floor to
// its exact reviewed test methods and parameter rows from MTP schema 1 (SelectionValidation).
// See the delivery guide for the qualification procedure and intentional selector overlaps.
internal static class ApprovedSelections
{
    internal static readonly IReadOnlyDictionary<string, string> Rows = new Dictionary<string, string>(StringComparer.Ordinal)
    {
        ["SecretKit.Infisical.Conformance.Tests:/*/*/ProcessLifetimeTests/*:3"] =
            "57a72d26be94ffb3ceadb8a13e0735d4781bed7ae78b82cc3f7873bb9521ac1f",
        ["SecretKit.Infisical.Conformance.Tests:/*/*/OwnedSandboxTests/*:11"] =
            "3a43919f6861ba7f10a3397b337233a80c834776656303670c8b908086e11ddb",
        ["SecretKit.AzureKeyVault.Conformance.Tests:/*/*/AzureVaultFixtureProvisionerTests/*Delivery*:1"] =
            "a06a3f805ec122eb03d289493a40fe05d584d3afbc447044ed0b37067b5242f8",
        ["SecretKit.AzureKeyVault.Conformance.Tests:/*/*/AzureVaultFixtureProvisionerTests/Webhook*:1"] =
            "c4dbfae45694c8bdbee8eb62b5ca5bd4134fb941deeb071e7f7bf77b71f4be0f",
        ["SecretKit.AzureKeyVault.Conformance.Tests:/*/*/AzureVaultFixtureProvisionerTests/HostedWebhook*:1"] =
            "5c22b7d55946d84217acd3be69c60d293dee027acc190a00672a14d5d9ab6b09",
        ["SecretKit.Infisical.Conformance.Tests:/*/*/LocalProfileAdmissionTests/*:131"] =
            "0b6c2b99d0c752911f86deceaece2159ef2fb2d9300cbf799e55f6ccb3a96a94",
        ["SecretKit.Infisical.Conformance.Tests:/*/*/LocalNativeProofTests/*:105"] =
            "dd81525f076ce051079896aecf38d7423dc9b210e33b4c5545accee28def31ea",
        ["SecretKit.Infisical.Conformance.Tests:/*/*/FreePreviewProofTests/*:64"] =
            "f2f59dfdf50f69c9ef60e3afee6872cd8b8165e0b6d93e1e7ec3120cf52b8202",
        ["SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalAuthenticationFamilyTests/RuntimeBootstrapRetainsOneAttemptAndRequiresIndependentLifetime:25"] =
            "3e43f287173b6919074881e35a0ebe8aeec3f014e2ca27e37de577e44da2d168",
        ["SecretKit.Infisical.Conformance.Tests:/*/*/LocalProfileFunctionalAdmissionTests/*:96"] =
            "b574c97bc89efc5dcf9f344bd7d24f121bf5488d668c21c4cb0ddecda9516ac0",
        ["SecretKit.Infisical.Conformance.Tests:/*/*/LocalProfileUpdateWitnessTests/*:3"] =
            "e6d97f9cd3030cceff847c8f3912f5e3ef424639eca3ebc72be1f927e3351979",
        ["SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalPeriodicRenewalGateTests/*:1"] =
            "bd6760c93a53f73080b527afa5e46a8fa9ba0f7fcbcdd43a521cc8ec2bf2f7c9",
        ["SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalRotationCancellationAdmissionTests/*:1"] =
            "05a071d015069dfb90f3ae88de41656b0cf167b542b5321226cb64ec646afd36",
        ["SecretKit.Infisical.Conformance.Tests:/*/*/RuntimeHardeningAdmissionTests/*:110"] =
            "635b9f4eedd3712df99b96e24924753c411653aeb7ef2dbcb0413c0ee0e33f14",
        ["SecretKit.Infisical.Conformance.Tests:/*/*/EnterpriseHardeningAdmissionTests/*:10"] =
            "3ab81e0c80997247730584f5fa4889dfd309109d80ddce1f93082cda201f1550",
        ["SecretKit.Infisical.Conformance.Tests:/*/*/PermissionFixtureHttpServerTests/*:12"] =
            "c921916bc58c4adac56c0fbaa91c7e52c371d9cd50220e2abd8888c2eea79534",
        ["SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalAuthenticationFieldTransitionTests/SetupStoresTheIdentityNameFromAnExactUtf8Frame:1"] =
            "5f24b06b0d9c7e2b7c5872140e6429a1f29fd26fe19916e6c6e567143e284bc7",
        ["SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalAuthenticationFieldTransitionTests/SelectedFieldContrastsRejectNoOpsAndPreserveDeniedBaselines:59"] =
            "0d653cea5369e9bb5fea9113711558817f4cf4d5f8516819e31d0556a7901c54",
        ["SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalAuthenticationFieldTransitionTests/OmittedLdapLockoutRequiresPreservationOfEnabledBaseline:2"] =
            "7855a744568058fffa23eda2987b5a7d2bd6a995fdd516c8c4018e4c74c24f0b",
        ["SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalAuthenticationFieldTransitionTests/OmittedLdapLockoutNumberRequiresPreservationOfSeed:6"] =
            "ca4c88abb80fb3a5fbba82f1ec40d811707acbaf5b7ca0ae3bc6235569372fe4",
        ["SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalAuthenticationFieldTransitionTests/OmittedLdapTokenPolicyRequiresPreservationOfSeed:2"] =
            "733051190b3064f8a2089483df3a240c54ddcba9768c9e1aaa7c78bbded1dae5",
        ["SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalAuthenticationFieldTransitionTests/InvalidTransitionWitnessCannotAdmit:4"] =
            "d9670dd875c0da15d1cde7bf708c5a5ed78128a6ff26567076d72b80978ca467",
        ["SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalAuthenticationFieldTransitionTests/UpdatedMetadataWithoutAuthenticationTransitionCannotAdmit:1"] =
            "6acbe7f671149bf2437698b025d3f79fb082bf2e909ce5bd754f4a55fd96ce12",
        ["SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalAuthenticationFieldTransitionTests/IssuedTokenPolicyMustFollowTheObservedConfiguration:4"] =
            "b3efa67623043ca525c3d7933ffc3477960d9810c6bd01b13f188dea2e4fcd60",
        ["SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalIdentityAuthenticationFamilyTests/ConfigurationBoundariesObserveFreshResourcesAndNeverReplay:5"] =
            "f5436938ef525d297666502a4727fbdedea66bf9cc3c1864776ed1c3c8fce5ab",
        ["SecretKit.Infisical.Conformance.Tests:/*/*/LdapDeclarationTests/NativeLdapRequiresDeclaredManagementScopeBeforeOpen:15"] =
            "03ffc81f48bc10e9455a8e11d09d55d02a61580b94913cddc6f0d43c4b2696b4",
        ["SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalPermissionFamilyTests/OrganizationRoleAccessDoesNotEstablishRuntimePrincipal:2"] =
            "061e4b6325113175c6ea1f2729babed4f900c2c9690c90909848e4e38222ffe2",
        ["SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalMemberPermissionEffectTests/EachOrganizationReadNeedsItsOwnIngressRequest:2"] =
            "6f67ae0f1793248b63bd3405a4fa09c7a20793f928915bdd7f066300d616ed38",
        ["SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalMemberPermissionEffectTests/MemberCleanupRejectsUnmatchedTerminalActionEvidence:5"] =
            "fae2aaaf7ac98892365cde18d9c6adbd7a26360f7901d1d8d6b174c441ce1552",
        ["SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalGroupPermissionEffectTests/DeniedOrganizationGroupCreatesCannotReuseAnIngressRequest:1"] =
            "b377f9b01f9ed0d1797124d7839dae8fb04e8998cb3a70140805a8b3287c36a0",
        ["SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalGroupPermissionEffectTests/GroupCleanupRejectsUnmatchedTerminalActionEvidence:5"] =
            "e23c6f85e58bfb797b9951568021c834ca41240077ff8f511442b92f054b2a72",
        ["SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalRolePermissionEffectTests/DeniedOrganizationRoleCreatesCannotReuseAnIngressRequest:1"] =
            "6eb8915fa08f37b82f67ec0f8b76c9333f60c483b781ecf0218aada4d6ddd1fc",
        ["SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalRolePermissionEffectTests/RoleCleanupRejectsUnmatchedTerminalActionEvidence:5"] =
            "935a844617e01cb5cf272f1e916e2d5d0cae4bb03b4429ffc9c40eb78eb9d48e",
        ["SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalRolePermissionEffectTests/FullPersistedRoleCannotBeReplacedByMetadataEcho:128"] =
            "4e2d53bb356135aee30f3e8dc87610823c1d0b437d65f6af64129280f80e151a",
        ["SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalGatewayPatchEffectTests/DirectInjectedEvidenceIsValidatedByHost:9"] =
            "8df5ede09a44c5e6e781357da37fda06bdbc325aa11107ad547e87e2ae2d9ebf",
        ["SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalGatewayPatchEffectTests/GatewaySeedAcknowledgementMustMatchOriginalSettlement:1"] =
            "f122dd54d40a921bbf655ba3723ce248b89103f1a402f6111240293d0aa04e67",
        ["SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalGatewayPatchEffectTests/RejectedIdentitySeedCannotAuthorizeGatewayRemoval:1"] =
            "a4676194fcc2b18ddf3814f47ba366f0c8bf31667ae8b4775115c750847d4e9b",
        ["SecretKit.Infisical.Conformance.Tests:/*/*/GatewayPatchDeclarationTests/NativeGatewayPatchRequiresDeclaredManagementScopeBeforeOpen:10"] =
            "5ebfe48217a37c5b886600d210274fc6825136f086cd4ca2ce969c5c62bfe6e5",
        ["SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalProxyPatchEffectTests/OriginalProxyCleanupRequiresSettlementDeleteAcknowledgmentAndTerminalInventory:4"] =
            "b3f1bdd99081c5ce174324045ad4fee0ad9561937d79a47a00932f8f48a5013a",
        ["SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalProxyPatchEffectTests/ConfiguredDeliveryCannotProveWrongFieldRejection:2"] =
            "a6bf69b6220565de9aa2f881b906b4cfdef5fc2855d447dfc60177060dab2021",
        ["SecretKit.Infisical.Conformance.Tests:/*/*/ProxyPatchDeclarationTests/NativeProxyPatchRequiresDeclaredManagementScopeBeforeProjectBootstrap:10"] =
            "e9f4222fab696ff89e326aac64f970a01c6db930a3e5cafca457dbbfc48d1335",
        ["SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalSqlRotationPatchTests/UnsettledWorkOrBorrowedDamageCannotBeForceCleaned:6"] =
            "5446098605692f63f5addfdc975fe0373a51acd898055aa987f1d652e02319bd",
        ["SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalSqlRotationPatchTests/UnmatchedSeedCannotSelectAnObservationOrPatch:9"] =
            "df689c7e06896e83fb0fe14a3581aa5a2df189b23c761bacfe30f8d4a345e1be",
        ["SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalSqlRotationPatchSourceTests/*:44"] =
            "dfaf72cd9dc2e183110b5f67839d124a1a488ccb7dad91583bb092fed6f0d242",
        ["SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalDatabaseFamilyTests/*:40"] =
            "b9bbc2e7de900f922c5861db7249a27c918d798321d56384d9dc3eb2dd0826ae",
        ["SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalSqlRotationPatchCalibrationTests/PublicManagementSeamCalibratesSeparatePersistenceMaterialBackendAndJobJournals:3"] =
            "e6600d8744dbb6555465bb7b4a3b8d58145b64d87faecb8ab5429e289cd76b1f",
        ["SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalAuditPermissionEffectTests/UnclaimedSignedReadIngressCannotCertifyAuditPermission:2"] =
            "0c5fc028a36b71620f07486a00ef0a135dc44f4452a4ff21b6f2aee310f2c806",
        ["SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalAuditPermissionEffectTests/SignedAccessSnapshotsMustPreservePriorDecisions:6"] =
            "af2b5f92c4ab9e154fcb0334fbe6fc79ebbcc95ce215efac7aaaee197f1f95a8",
        ["SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalAuditPermissionEffectTests/PublishedSeedRequiresUnambiguousCredentialIssuance:2"] =
            "dd5a5da012e61ffa5bfd1da41875e96d847b88a50f6edae38e3741013469ccab",
        ["SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalAuditPermissionEffectTests/LostOriginalReceiptRemainsImmutableWithoutReplay:16"] =
            "2fb026840630a154ddf5de11c08564531dbceb22807437fe698731dfd59a7154",
        ["SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalAuditPermissionOriginalTests/OriginalSeedCensusMustAuthorizeReleaseBeforeAnyRemoval:5"] =
            "25691dfd4b5302d2d6e6a3327253af4e4a20e1ef842279fb6c411aae4d3b8f41",
        ["SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalAuditPermissionSourceTests/CancelledSeedSettlesAtItsOwnDispatchBoundary:2"] =
            "43e0b02460ed766b34debc92f9582950d103850a7b55b99e7f28fa3835cf0f16",
        ["SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalAuditPermissionOriginalTests/OriginalPolicyAndActivationRequireTerminalCustodyBeforeRelease:8"] =
            "3a18c8c4f2af088948188d26cff6107fa4fdad2dd5a2d71fa06eb203b3045276",
        ["SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalAuditPermissionSourceTests/LostPolicyWriteBeforeReturnedReceiptStillNeedsOriginalCensus:5"] =
            "62abebd89871e29f85c9efea5f557894f3a742bb890d070cf761d78c17506487",
        ["SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalAuditPermissionSourceTests/LostTemplateActivationUsesRecoveredMembershipBindings:1"] =
            "214c8e45a244c4abfe26187cd59d1e90227bd8d7f0427ffb673996f6d7b8c696",
        ["SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalGovernanceFamilyTests/LostShareCreateCannotSettleCleanupWithoutItsOriginalId:4"] =
            "bd9a6f5b1d362eaa016b0319417302da85e1bb4261d653b396539632eed27a06",
        ["SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalGovernanceFamilyTests/OriginalCreationFenceSettlesLostOrRejectedCreate:8"] =
            "80e1dd430c0af753e1b6f4c28ced9dd56f85a86381ff8bd803c542fa571875a9",
        ["SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalGovernanceFamilyTests/UnprovenOriginalCreationNeverSelectsAnotherShare:8"] =
            "ffb83476d6f356865be90dae905d00583322b3423f4f6f861552d046d2f8ea06",
        ["SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalGovernanceFamilyTests/PendingShareOriginalBlocksRecipientAndCleanup:3"] =
            "c5c3626b43bffa8c4ede6abffab88cc8de65a4490cb4ff3882d6060e5864a26a",
        ["SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalGovernanceFamilyTests/SettledShareOriginalAllowsOnlyTheRemainingWork:6"] =
            "424d2417b5906d9ec697feb519b5bd029210854c52d7d5a9191624d1a3f42e9e",
        ["SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalGovernanceFamilyTests/RecipientLookupAloneCannotArmSelectedShareMutation:2"] =
            "e26c1cdf90ce194ea92f941ef86b419ffb5aee751b7a96e1f7ea8f1dbb057b9b",
        ["SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalGovernanceFamilyTests/ObservedShareOperationDoesNotAttestAdministrativeRights:2"] =
            "3c852c37db59408dc97e5745ba8e65ebb8f2a8cc1209cefc0521aa96ad62bf7d",
        ["SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalProjectFamilyTests/OnlyMeasuredPrerequisitesAreConfirmed:1"] =
            "82f4f528ac148d95f97a92c3b60c8411f50ce371c05f3ea2b68a44d0f6453b47",
        ["SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalProjectFamilyTests/NativeOrganizationGroupExpiryRequiresDeclaredManagementScopeBeforeSetup:12"] =
            "a411634233a7c77f394e885e2770fed7333d21a9304247f3ffa930f06f0735f9",
        ["SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalProjectFamilyTests/NativeProjectMembershipExpiryRequiresDeclaredManagementScopeBeforeSetup:12"] =
            "84b044f922cc93ed47d2bcf65008cdc7464cb85aaa1cb25cf4dd3402b10abc83",
        ["SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalPermissionFamilyTests/NativeTemporaryPrivilegeRequiresDeclaredManagementScopeBeforeSetup:12"] =
            "aada947e46465c8d4ef4520468753db0172e50960747e7ce079cd7124178f0ba",
        ["SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalPermissionFamilyTests/OriginalProjectPrivilegeCleanupRequiresAcknowledgedId:12"] =
            "2eddd1d60f76dc6453f6dbc6da7348f7d8e295ebf578e2f42ce4be0f3211cdc0",
        ["SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalPermissionFamilyTests/OriginalLegacyPrivilegeRequiresIdBoundCleanupBeforeSetup:4"] =
            "e3fec5e42ba8a405fa77111a179a4b59dfab95f214a4be43203868c64e8dbcee",
        ["SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalPermissionFamilyTests/NegativePolicyAndReadbacksNeverConfirmUnknownPrimaryShapes:1"] =
            "108e74d6692cca1c9694dbe1cc39c20f2ec375ee878c48377fcc7c43b004653a",
        ["SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalShareObserverTests/FiniteShareRejectsMissingOrFalseExhaustion:34"] =
            "9df02b2ce52cb4c005a988b9de319158a787aef96cf9d0aeb3bc4ddae351ceb1",
        ["SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalShareObserverTests/ShareDeliveryPreservesExplicitFiniteOrUnlimitedMeasurements:5"] =
            "cc99ae9ac49d6ee8bbeddf97b72074fb5b0c8d3e475f235145b4540b571f8230",
        ["SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalGovernanceFamilyTests/FiniteShareDeliveryRespectsCapWithInjectedObserver:10"] =
            "54a8db13356a0ac086f43f1a773ca06fc1eeef637d35226180368838e2946753",
        ["SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalGovernanceFamilyTests/ShareDeliveryMustStartAtTheObservedAccessCount:4"] =
            "ac10e16a485e57137db708a5a5c4c82e4faafe333d91916479f0d049098091d7",
        ["SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalLifecycleFamilyTests/RuntimeDefinitionCleanupRequiresClearedLeaseInventory:9"] =
            "29ea03c0c7aecdde4510cc06eec677dd262d7c27358e6cc8012b49110ef01b2d",
        ["SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalDynamicValidationWitnessTests/ValidationCleanupDoesNotDeleteDefinitionOrFolderWithoutLeaseInventory:6"] =
            "e28f023ffe34693aea51acdee85910fe73d7c742050b6f7d5619d6e4811f3e35",
        ["SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalDynamicValidationWitnessTests/ValidationCleanupRetainsDefinitionAndFolderAfterUncertainIssuance:1"] =
            "9cd6fadff30e375f94fb79214bcac5e9d4b91fe5ca62b5680a96d2fb5601ec00",
        ["SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalDynamicValidationWitnessTests/ValidationCleanupRetainsFolderWhenSeedDispatchIsUnsettled:2"] =
            "891e3170a62fc0212a871588108dc74f01913c29f03f79f9d0b065295d576794",
        ["SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalDynamicValidationWitnessTests/ValidationSeedCancellationRetainsFolderOnlyAfterDispatch:2"] =
            "74053a9b0d72de8618e4972d1d4931fd05a7323d5075ef546b7e41f8df38566c",
        ["SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalDynamicValidationWitnessTests/ValidationCleanupRetainsFolderWhenRuleRemovalIsUnconfirmed:2"] =
            "77f231c20110de93d9eb045a7c398bedf789fae67b15767762cd707e49e3a0c3",
        ["SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalRotationValidationWitnessTests/RotationValidationRetainsFolderWhenRotationRemovalIsUnconfirmed:2"] =
            "3939696c763005217c7842c9679e38536fbe6559b082fc1973bd7d80c03cb37b",
        ["SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalRotationValidationWitnessTests/RotationValidationRetainsProviderRecordsAfterIndeterminateManualDispatch:3"] =
            "117dbb5f10e14b940c9044954aa5703b2b8954c8a1c4091844ad9e4119bc64da",
        ["SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalRotationValidationWitnessTests/RotationValidationRetainsFolderAfterUnacknowledgedSeed:3"] =
            "26702d349db113955c188d06d829e238b5b8d97a7c296f15ad8555042fa944a8",
        ["SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalDynamicValidationWitnessTests/ValidationRuleCleanupRetainsFolderAfterUnacknowledgedSeed:2"] =
            "ea294e4cc735a3559717b0d8ff4ff6453727733752b80f3a1b3a8c3004574759",
        ["SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalGovernanceFamilyTests/CleanupNeverDeletesASubstitutedResourceId:2"] =
            "c4b7746889aae4969c771dabbad53c205dd66d888e5470229d94f1a322fbef36",
        ["SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalGovernanceFamilyTests/ShareCleanupRequiresConfirmedOrganization:4"] =
            "da07abedb84215a8d587f0a36b70ab6e6d81b3da5c25034ac396171c839922cd",
        ["SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalGovernanceFamilyTests/RenamedAcknowledgedShareCannotBeCertifiedAsCleaned:4"] =
            "7a16444a7aeed89703e52b6f1c669d718d174b336b058fd88cdde923b2ad6ec9",
        ["SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalGovernanceFamilyTests/CorroboratedShareDeletionAllowsAbsentResponseName:2"] =
            "c66e62ff97f152dffc4ebe7acbb87237659132faccb3589b98ad6b8b31fb4832",
        ["SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalSqlInputEffectTests/SqlSeedWithoutTerminalSettlementRetainsDefinitionAndFolder:2"] =
            "07f843e13fab8e3be59882f7ac0a5ba0a9c45d636f2451594f444626691b470e",
        ["SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalSqlInputEffectTests/SqlUpdateWithoutTerminalSettlementRetainsDefinitionLeaseAndFolder:2"] =
            "ead439bce9fcaab615bac42d3595163372002aeed2f091c7822a99c606067400",
        ["SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalSqlInputEffectTests/SqlCleanupRequiresIndependentDefinitionAndLeaseAgreement:2"] =
            "fa3057ecb03543791abc0283ff2f525b614461dcb76cf93bd37cbcfb602b48f2",
        ["SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalSqlInputEffectTests/SqlCleanupLeavesReplacementDefinitionAndItsLeaseUntouched:1"] =
            "65049347de3e417b74032772c987805794ab53e3d3bc695657f874240933eb5b",
        ["SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalSqlInputEffectTests/SqlAppliedButAbsentFenceCannotAuthorizeCleanup:2"] =
            "9bb656eab8691e76bae91c4521b94376e8f521d7c61b40db5c576de8fa2a1c74",
        ["SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalSqlInputEffectTests/SqlCleanupRefusesAnInventoryContainingAnUnownedLease:1"] =
            "3d043806bff1b373fc887751c29580eb69d57e793c4fa36956ee58939990e198",
        ["SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalSqlInputEffectTests/SqlCleanupRetainsDefinitionWhenLeaseRevocationIsUnconfirmed:2"] =
            "30b8d09247d7e16a484ab8f74fbd4da0a1de37e7520f761e86bc776e7ab70472",
        ["SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalNonSqlInputEffectTests/UpdateWithoutTerminalSettlementRetainsOwnedDefinition:3"] =
            "39271d33d225b893135ddb363c8b2bd0f1c7db8a9098b5d58cb0c6f3bfbf22b2",
        ["SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalNonSqlInputEffectTests/SeedWithoutTerminalSettlementRetainsOwnedDefinitionAndFolder:1"] =
            "635775a612f457d47b8c5dde19b7a660d6fa039d144a77126d70c7b280542ab1",
        ["SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalNonSqlInputEffectTests/CleanupDoesNotDeleteAReplacementDefinitionAtAnOwnedName:1"] =
            "4ee1745099fdb1658bab080f4ae5e2e5726bdbceb5735535238247bc3444d486",
        ["SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalNonSqlInputEffectTests/EitherNonemptyLeaseInventoryRetainsDefinitionAndFolder:2"] =
            "1d8f148a5bb37b19bc5aae4d1588c26d9560036ac7fc04eb8c3ce398575a7b1c",
        ["SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalNonSqlInputEffectTests/LostOpenAndIncompleteClosePreserveBothFailureSignals:1"] =
            "b8c21ea869e47051ab6679bafa2e6e07bc3743ea35381b8fcbc435019a86ecef",
        ["SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalNonSqlInputEffectTests/NativeNonSqlDefinitionChecksScopeBeforeSendingProfiles:5"] =
            "c058a851efb70c3f23509853fdfea97bb56d669912f94e3c9ef018abef2ab804",
        ["SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalSqlInputEffectTests/RejectedSqlCloseDoesNotMaskLostOpen:1"] =
            "a48b6e47dc9c35ba755089f466a6aea67293bd054c6575fcd039ce6e8b033264",
        ["SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalSqlInputEffectTests/NativeSqlDefinitionChecksScopeBeforeSendingProfiles:5"] =
            "0eca19f0420df610e4c4a3a56902b699c8b8bc69507336bb39308188137118a1",
        ["SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalSqlInputEffectTests/OmittedSqlInputsRequireTheOriginalCommittedUpdate:42"] =
            "591ad2aae663e9a2671eb134bc311a390c784b31552b455f8afa69c7d8820b07",
        ["SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalSqlInputEffectTests/IneligibleSqlRecoveryCannotRemoveRootOrDropRegistration:4"] =
            "d54c448f0b4639f06a6047e31279c300b72da117d42cdabbc6b1e03117a5e802",
        ["SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalSqlInputEffectTests/RejectedSqlRecoveryAfterObserveFailureRetainsPrimaryDiagnosisAndRoot:2"] =
            "06b1fa328286e064bd56bd0faeed51237fa1ed8ac431106878ebbe8b4c60bb97",
        ["SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalSqlInputEffectTests/FormerDestructiveSqlCloseCannotRemoveOwnedRoot:1"] =
            "72b7441109900ae39bdedc2fa64b6e062837ad9bbec3bdca2863724dde53f87d",
        ["SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalSqlInputEffectTests/DirectSqlRecoveryAndReleaseHttpBoundariesEnforceSingleUse:1"] =
            "969c4940d56bf42e84789b0f3bedb51ef504f615ed29867cf77e6215429bebf3",
        ["SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalSqlInputEffectTests/ChangedSqlStateAfterRecoveryInvalidatesReleaseAtRemoval:2"] =
            "d729954da0f8a8f4f83e0c3e471d6134316f687bd23e100c06cdb7fc97936db9",
        ["SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalSqlInputObserverTests/SqlRecoveryCannotContradictLiveMutationReceipt:1"] =
            "8c8693f9d5fc879022bf82c9ec0241bda03c98953f6c968b8f1ba240fb2d8ded",
        ["SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalNonSqlInputEffectTests/IneligibleNonSqlRecoveryCannotRemoveRootOrDropRegistration:4"] =
            "b3a769c34e853ff833ee0bd492d97ec64fa47c2d69271d488f9e67ce9fcdb7f6",
        ["SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalNonSqlInputEffectTests/RejectedNonSqlRecoveryAfterObserveFailureRetainsPrimaryDiagnosisAndRoot:2"] =
            "3e883f35d45eeb47dc2e153928aec7bdcf51c6f153689f205d2835f4b00316b6",
        ["SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalNonSqlInputEffectTests/FormerDestructiveNonSqlCloseCannotRemoveOwnedRoot:1"] =
            "937bc404fa128cded9db95e7de09e4319e73573d9825eac5be8bc69aff335cc5",
        ["SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalNonSqlInputEffectTests/DirectNonSqlRecoveryAndReleaseHttpBoundariesEnforceSingleUse:1"] =
            "d15f390bed20033fbc05023870c545e895c45a745e0e51c242e5bfe4dfce3092",
        ["SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalNonSqlInputEffectTests/ChangedNonSqlStateAfterRecoveryInvalidatesReleaseAtRemoval:2"] =
            "cc1f86de164008324237bc3d55e34af0bb07cf53d98d9e911a0c8edaaf363e33",
        ["SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalNonSqlInputObserverTests/NonSqlRecoveryCannotContradictLiveMutationReceipt:1"] =
            "b26486a2198d3e5eddbc15981e8d39af38bef5cc632377c69abdae83508cf36e",
        ["SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalRotationMutationTests/RejectedRotationCloseDoesNotMaskLostOpen:1"] =
            "fabc019a24b2aad37158a80ab47fa0222d7dd8a5ec0ada910b248dc000432218",
        ["SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalRotationMutationTests/LateOriginalDeliveryCannotAuthorizeRotationRemoval:1"] =
            "d3c2c2d8ab564c79214d857a27d5325ed6fb6c285892050e267aacc80536434d",
        ["SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalRotationMutationTests/RejectedRecoveryCannotMaskLostSettlementOrRemoveRotation:1"] =
            "e7a7aad4d0248e9fcd49f075d02ea47d3694439a37f3848da11012010f2fb00a",
        ["SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalRotationMutationTests/OriginalReceiptAndRecoveryCensusMustAgreeBeforeRelease:7"] =
            "22de94ad0ceb0772b7b7c0fcc7aea6e06c2d32e808faf34faa5c8d552e9f75c8",
        ["SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalRotationMutationTests/RecoveryCannotRewriteAnAcceptedRotationSettlement:7"] =
            "bd1d8b6d6463d2b2ecedb229740c27820c0e8c82685fdbccf3e92703fad4e666",
        ["SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalRotationMutationTests/OriginalRotationEvidencePinsCanonicalOwnershipBeforeRecovery:2"] =
            "4ad10caad5489243591356d77111126222496a8db7cc1229dad61eab8cb7f2ee",
        ["SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalRotationMutationTests/IneligibleRecoveryDoesNotIssueDestructiveAuthority:2"] =
            "a7cddd02c09dd79286424ee21dc68cec6a74756fc152bb01f044eb9120aee4f9",
        ["SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalRotationMutationTests/ChangedIngressAfterRecoveryInvalidatesReleaseAtRemoval:1"] =
            "f31a16a1c0a70072472f3e190be510d945fc79aea397e82eb9f7172b369e2685",
        ["SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalRotationMutationTests/LostSettlementRejectsWrappedOriginalGeneration:2"] =
            "434a733f46bee88671ef6a7949513768cd6c841dd2aa26634c4d0f23c64d9fe4",
        ["SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalRotationMutationTests/LostSettleCannotReleaseAnIdentityOmittedFromRecovery:3"] =
            "6af4afdf72e3f92fce0330526ddcfacc4818ff63774d52b31caaf8dcd3ed2858",
        ["SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalRotationMutationTests/LostSettleCanReleaseAfterJournaledIdentityAndResourceRetirement:1"] =
            "14308bc4c7a7841fc3ff4cbf5eb745e21555673fae5d763d95b206f34a957ce4",
        ["SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalRotationMutationTests/FormerDestructiveCloseCannotReleaseAnOpenedRoot:1"] =
            "d446e217d393de3b375381f1b849ff18b812980babd7b7baeee2a8334788f6b0",
        ["SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalRotationMaterialTests/RejectedMaterialCloseDoesNotMaskLostOpen:1"] =
            "8bffae99bea6073847e6245193262f8a22937e93818adbd800638481ee49cae2",
        ["SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalRotationMaterialTests/IneligibleMaterialRecoveryCannotRemoveOwnedResourcesOrDropRegistration:4"] =
            "3e99b26c01da18cdc153d251c31ca1d545dd1d14fa0cb93903b321b296459959",
        ["SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalRotationMaterialTests/RejectedMaterialRecoveryAfterReadFailureRetainsPrimaryDiagnosisAndResources:2"] =
            "7f50119b6739c2a390e2e5b383c6f23b32ec5a6a6a473f6fdaa94d0e3722950d",
        ["SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalRotationMaterialTests/FormerDestructiveMaterialCloseCannotRemoveOwnedResources:1"] =
            "40fc3b691b6b0c967db959327c69fd6e5e2ea97caddb51cc2ed2d07bfa24e76d",
        ["SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalRotationMaterialTests/DirectMaterialRecoveryAndReleaseHttpBoundariesEnforceSingleUse:1"] =
            "c43d8afe9e40362fd2243f36ffd4093f4a931c975d20bbe9a00908cfb8e91408",
        ["SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalRotationMaterialTests/ChangedMaterialStateAfterRecoveryInvalidatesReleaseAtRemoval:3"] =
            "d188148d8531954a8ae8ef861e1af75b221e90e9015ab793f0ba9667536646ce",
        ["SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalRotationMaterialTests/MaterialRecoveryCannotContradictObservedReadStatus:1"] =
            "a3a9861c0b4b0c4f833595c4e697ebdc0f49996a80671de8c5ffede35d5f354e",
        ["SecretKit.Infisical.Conformance.Tests:/*/*/RotationDeclarationTests/NativeRotationRequiresDeclaredScopeBeforeOpen:10"] =
            "94269f2ccf86fefafc88a9bafded576fd7c996f7835d09d383f8fb0d0043934a",
        ["SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalAuthenticationFamilyTests/RejectedExpiryCloseDoesNotMaskLostArm:2"] =
            "259943a3cfcbc69807a99ac72b49673f682ba32f1926ca1e3fbfb3077e066380",
        ["SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalAuthenticationFamilyTests/NativeExpiryArmRequiresSelectedDeploymentRelease:6"] =
            "9d35e7485eddc8585b602894e82562e013f7ce8f209b6b424f58a057050a5451",
        ["SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalAuthenticationExpiryObserverTests/NativeExpiryArmAcceptsOnlyTheAdmittedRuntimeRelease:2"] =
            "a2565a3d16f369684cc63713895cb8bf8fc63a48a535d6e32ce4bd0470852128",
        ["SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalPeriodicRenewalTests/LostRenewalOpenRetainsDiagnosisAcrossCloseOutcomes:2"] =
            "7e25a7cc1156bf8d920abdc93f6e975cbdfa75aa17b8db9cd74e59193ff6327e",
        ["SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalPeriodicRenewalTests/NativeRenewalChecksScopeBeforeCredentialBearingOpen:5"] =
            "749f39c1c3479bcb86cd36908c0c0db99a51cd4f97cc10c0621373049b66381d",
        ["SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalPeriodicRenewalTests/ForeignIngressAfterCommittedRenewalCannotAuthorizeRemoval:1"] =
            "9fc4dce402585a66bca7a930152764082e2142749e9b83901231111b6745b6ee",
        ["SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalPeriodicRenewalTests/PreSnapshotFailureRetainsDiagnosisAndOriginalRenewalPostAcrossRejectedRecovery:2"] =
            "79feef3cfb5af7414268941cdd5c2976770e787887afe5baba2de7c33a3dcf43",
        ["SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalPeriodicRenewalTests/OriginalRenewalReceiptAndRecoveryCensusMustAgreeBeforeRelease:12"] =
            "a81fc684ddf090e9a922334c1b8a2e8b9e3d0d81e08bf8abe102f048fafe13f0",
        ["SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalPeriodicRenewalTests/RecoveryCannotRewriteAnAcceptedRenewalSettlement:9"] =
            "0a977813cde2d30aa034cca20b02e96f34d0149f333751c77152e7da7205fe60",
        ["SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalPeriodicRenewalTests/RecoveryCannotOmitOwnedCaptureOrAcceptUnqualifiedLifetime:12"] =
            "bd615f0d87f02334ac89b528903ab1803064ea6f29c06b27b7f9358fbec9285e",
        ["SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalPeriodicRenewalTests/SettlementRejectsBorrowedRowInReplacementAndSameCredentialMismatches:3"] =
            "b0823832373eb30a7259e9b5c0ebd5ee5ed42596a094509aaadbd83394790ed7",
        ["SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalPeriodicRenewalTests/QualifiedRenewalLifetimeRejectsOverflowAndMalformedBaselines:1"] =
            "95af447e63e3fb8362b1c59d344c79309623fa6becc3633fe3af98162fd3bb06",
        ["SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalPeriodicRenewalTests/ReceiptCommitCountAndExpectationContradictionsRejectRelease:5"] =
            "7adfccf81696146e7fda8a5990fc17f039b5ff0f6ac1ca534347c79973302897",
        ["SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalPeriodicRenewalTests/DirectRecoveryAndReleaseHttpBoundariesEnforceSingleUseAndExactCensus:1"] =
            "0766392e06a5145034e1d28aefa47e31bf1e3ada0cef5d9c4c24c64448016ab8",
        ["SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalPeriodicRenewalTests/IneligibleRenewalRecoveryDoesNotIssueDestructiveAuthority:3"] =
            "c344146b7d6ceaf96c9f3d6dc0d9b415386dcdab6a66be0de3a16af42e7d12d7",
        ["SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalPeriodicRenewalTests/ChangedIngressAfterRecoveryInvalidatesRenewalReleaseAtRemoval:2"] =
            "9e9966efb67dfbe3b8b729d7a164a8d2be8ae3cf93d4015f35fbaaab57466988",
        ["SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalPeriodicRenewalTests/FormerDestructivePeriodicCloseCannotReleaseAnOpenedRoot:1"] =
            "02de4c0fd0eac3cc73ac19e40999933b8eac26e6eaa089ffcc5c385561b7c464",
        ["SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalRotationMutationTests/ScheduledSettlementRejectsContradictoryGenerationAccounting:3"] =
            "25fd161f923edef207744b335d934ca14c1ad187dee4ef01ee04ee85bb5b8c89",
        ["SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalRotationMutationTests/PartialSettlementCannotClaimMoreQueuedRotationsThanGenerations:1"] =
            "31404bb223fbb5dca396dfa8a7db00d3762cb5e6f9b29af12c60d919b213f4d1",
        ["SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalRotationMutationTests/OriginalReceiptDistinguishesBeforeSendCancellationFromPossibleCommit:4"] =
            "f404b51ad7183b2a7f2c0e62a09b9ce4c620a33e0e32678cd46fceba30a1fa2b",
        ["SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalRotationMutationTests/DeferredOriginalBackendWorkSettlesWithoutRedispatch:3"] =
            "63922850707a1ca7e7e31b986ec579af58b486bb8bd90e74a2c106d4ad4992c1",
        ["SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalRotationMutationTests/UnknownReceiptRemainsUnknownAcrossOriginalTerminalOutcomes:3"] =
            "d82a4f996d4d0116142978bf6b6aefaa94e9575fec8ab398e22ea9696a61fe52",
        ["SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalRotationMutationTests/UnknownNonAppliedOriginalSeparatelyAccountsForPreexistingQueuedChange:1"] =
            "d4ee8d80adf9674f3d9dd674606a9a37ccd77117af20bf0286ddbda9089e3ca1",
        ["SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalRotationCredentialHistoryTests/TwoSdkRotationsRetainPreviousPairAndRejectOnlyTheOverwrittenPair:3"] =
            "0f92e53a822e2098104ac69030a7ceda6b83fda804720b4d7d5173f51335f644",
        ["SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalPeriodicRenewalTests/LostRenewalCertifiesExpiryAtButNotPastTheEstablishedCeiling:8"] =
            "6ebca9e371cb08e60d6cac139d9711307d864dae991c9deba463a3e4f2b689fb",
        ["SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalPeriodicRenewalTests/InterruptedAttemptCannotConsumeAnotherRequestEvent:6"] =
            "1bfaa7c672aaaf6ca8867055ff49404506c1b74d990f05c4569c4a87d8a33742",
        ["SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalPeriodicRenewalTests/SameCredentialRenewalCleansCopiesWithoutRevokingBorrowedRow:1"] =
            "bd2c14d178ef9409b708fc22287e917ba9eb74de379ec10a2a061ebe850dacc3",
        ["SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalAuthenticationExpiryObserverTests/ConfiguredPolicyDoesNotReplaceCapturedResponseLifetime:4"] =
            "96f80a5ab591f657df674724dfed238a0af433e1ecda241fc3e902ab50a41193",
        ["SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalAuthenticationExpiryObserverTests/LostReplyStillClosesOriginalAttemptAndDestroysKey:4"] =
            "2663293a5a9168a5ff0d7a76e6dd504344dc976e7ac46f17770ffe254fcd59bf",
        ["SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalAuthenticationFamilyTests/IneligibleExpiryRecoveryCannotDestroyKeyOrDropRegistration:2"] =
            "82f14544c1752f92128d692c69b0ab42c83004e0d276ed9318e9e5d96cab63b1",
        ["SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalAuthenticationFamilyTests/RejectedExpiryRecoveryAfterObserveFailureRetainsPrimaryDiagnosisAndRegistration:2"] =
            "289229fd1b4b52b0afd2d4c76c3bf912193dbba969904c92da5a62346f1ba7cc",
        ["SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalAuthenticationExpiryObserverTests/FormerDestructiveExpiryCloseCannotDestroyKeyOrDropRegistration:1"] =
            "72d1b0bc9d5c2b4ef851d2f0adf09570a4d2a387b12d345114cb1c8eda02de73",
        ["SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalAuthenticationExpiryObserverTests/DirectExpiryRecoveryAndReleaseHttpBoundariesEnforceSingleUse:1"] =
            "5376e3a355f37f35a3f5ebc8ef72e74cc2c3611abac9cb709aef4c8c2469ee8f",
        ["SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalAuthenticationExpiryObserverTests/ChangedExpiryStateAfterRecoveryInvalidatesReleaseAtRemoval:2"] =
            "5bbdbe388d71656c743a09bc9df95570813302cebab0cb93f6a27d4f8f21f425",
        ["SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalAuthenticationExpiryObserverTests/CloseWindowFailureDoesNotMaskPrimaryCallbackException:1"] =
            "aed3dfe2daf9f4ef16deb63eff9c8046b4b682885a01aa7d737a02e9f04f958a",
        ["SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalAuthenticationExpiryObserverTests/ExpiryRecoveryCannotContradictLiveLoginReceipt:1"] =
            "29f7a74d75c1d39e18eb6b04b716e7d35850808f5239fc0a04ab19ee9e0f0f81",
        ["SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalIdentityFamilyTests/TemplateUnlinkRemovesAuthMethodFromExactIdentityReadback:1"] =
            "82a21d2722368ec0b67aa17ddc591687a405f933b31d3d51cd6bd68233288484",
        ["SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalIdentityFamilyTests/CleanupRequiresAcknowledgedIdentityAndCompleteScopedAbsence:18"] =
            "0b5992805b7e638373e08e2176fac995c55ae3953331731ad60d8ea702935307",
        ["SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalIdentityFamilyTests/IdentityListRequiresMatchingObserverInventoryAfterSelection:7"] =
            "633bf395089f266f73b0dc40c5990c4455d41f71440bf77ed9884b7c9297d882",
        ["SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalIdentityFamilyTests/EveryExecutableVariantAndCaseUsesOwnedStateThroughPublicSdk:1"] =
            "de2a7d22eb4fa14256e5a46c860e0f6fd1c14614f6bfb2a01ce97a52a8d35ea4",
        ["SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalIdentitySearchEffectTests/LdapLastLoginSelectedPageMatchesIndependentEnd:3"] =
            "4e32706eb391bae20e2e03f80e4cbe9e3d31164433a6bbef42afe89e5d8cefaf",
        ["SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalIdentityTemplateEffectTests/OriginalTemplateCleanupRequiresValidatedCreateOwnership:11"] =
            "a10b1247dd26c00c02ed86315bbfdc78add4eb3f65a2147a3479474c79a33cb4",
        ["SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalIdentityTemplateEffectTests/OriginalLdapTemplateRequiresAcknowledgementBeforeAttachOrLogin:4"] =
            "c9d765e7c2f7d0a329c446525d3978b8c02b37719cc4ae30d5adcf4683b880f6",
        ["SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalIdentityTemplateEffectTests/OriginalSelectedTemplateDeleteRequiresPresentUnusedTarget:9"] =
            "c6eb3997fa79edfd783bc8eb4b92ce02f2e30cab60858accc258ce080c0c8dd8",
        ["SecretKit.Infisical.Conformance.Tests:/*/*/(MetadataPermissionLifecycleTests|PermissionFixtureOwnerCleanupTests)/*:2"] =
            "60a391b5bd5ec8024f6dab2d161eed6208f0476a235b791aa3bf67fa64ac9a0f",
        ["SecretKit.AzureKeyVault.Conformance.Tests:/*/*/AzurePropertyCleanupTests/RecoveryWitnessRequiresBothExactVersionsOrNeither:9"] =
            "1fee4902cc6ba41b861f135e74b77a1dd8b0a0930dcc347efd0ebbedd2e5018b",
        ["SecretKit.AzureKeyVault.Conformance.Tests:/*/*/AzurePropertyCleanupTests/TagClearReportsEffectOnlyWithBothExactValues:2"] =
            "a1076b7c78614c8220d40abe58d82ccfbdac579aaaebfe5c5abfa9644e4b8a1a",
        ["SecretKit.AzureKeyVault.Conformance.Tests:/*/*/AzurePropertyCleanupTests/PropertyCleanupRequiresSettledOwnedVersions:16"] =
            "cfd9384fd0e547a50b81dfb925c96cc4545ca6e0a1a214d57444ebc42ea606f8",
        ["SecretKit.AzureKeyVault.Conformance.Tests:/*/*/AzureManagementFixtureReleaseTests/UnsupportedOriginalStatusDenialRefusesBeforeFixtureSetup:6"] =
            "c5ff162a7710fed91a7a6b57393c2cadd9f9c95f2896ae6dfa0eb1730ad80b45",
        ["SecretKit.AzureKeyVault.Conformance.Tests:/*/*/AzureRuntimeFamilyTests/TagClearWitnessRequiresAnObservedBaselineAndPreservesUnselectedTags:8"] =
            "9f5fc40f9c2c893f121653a0df27ee4ee51f07ff722218c6631613c53a8eca15",
        ["SecretKit.AzureKeyVault.Conformance.Tests:/*/*/AzurePropertyCleanupTests/VersionPairRequiresTheCompleteObserverInventory:6"] =
            "9eb09d4fd9539696b49938fb1b4d5de770822a05d93daac7a0d97c056dc29823",
        ["SecretKit.AzureKeyVault.Conformance.Tests:/*/*/AzureVaultFixtureProvisionerTests/WebhookDoesNotLinkReceiptAdmittedBeforeOriginalTriggerStarts:1"] =
            "59faafad0558364d863905fdf6df2e30c8ac9a9bd0e638efa6a4572566bde9f3",
        ["SecretKit.AzureKeyVault.Conformance.Tests:/*/*/AzureVaultFixtureProvisionerTests/NotificationOriginalTaskMustDrainAfterNativeAcknowledgement:1"] =
            "31d916d078801664df40807065aa051d179a2670a20dcc2e34ea04aa95f902a4",
        ["SecretKit.AzureKeyVault.Conformance.Tests:/*/*/AzureVaultFixtureProvisionerTests/NotificationRawProofSurvivesOuterSdkCancellationButNotBeforeDrain:1"] =
            "bba7b46e85fc1b4301b30a1e8fe80ee2dddf8bc11345f94e13e287e574d87912",
        ["SecretKit.AzureKeyVault.Conformance.Tests:/*/*/AzureVaultFixtureProvisionerTests/NotificationDisposalJoinsEveryOriginalBorrower:4"] =
            "f643c2ffeb4205c6f84479dc375ba5b53ee28de08369e2abd97cacfa3f0ca330",
        ["SecretKit.AzureKeyVault.Conformance.Tests:/*/*/AzureVaultFixtureProvisionerTests/RejectedWebhookBatchDoesNotPublishItsValidPrefix:1"] =
            "92d4580cad1b0c3e4a5ad8a0567580d7bf155638396c470f95ce35f6362916d3",
        ["SecretKit.AzureKeyVault.Conformance.Tests:/*/*/AzureVaultFixtureProvisionerTests/WebhookDoesNotPublishBatchCanceledBeforeCommit:3"] =
            "aed6f55749984b0e1ad39107d139a7e816d7601d26f988c4bf25e6658a04e117",
        ["SecretKit.AzureKeyVault.Conformance.Tests:/*/*/AzureVaultFixtureProvisionerTests/WebhookAppliesCumulativeEventLimitWithoutPublishingAnOverflowingBatch:2"] =
            "1398e5b8ee86bd2a678706775a968ca79dd49e6b59bc246a36ea10eabd5e4ace",
        ["SecretKit.AzureKeyVault.Conformance.Tests:/*/*/AzureNotificationFixtureReleaseTests/NotificationObservationRequiresExactUnorderedTriggerMembership:6"] =
            "aee2c2d8e289460b27a85ba47788beb3b15c217f0de5f13f1361993dcf82359d",
        ["SecretKit.AzureKeyVault.Conformance.Tests:/*/*/AzureNotificationFixtureReleaseTests/OriginalVersionTriggerRequiresReadContrastWithoutConfirmingIdentity:2"] =
            "818845a3ba9a95d8ca9e3d0dd9718e894e1e37f1ee7ab208386c379bcb6fddd7",
        ["SecretKit.AzureKeyVault.Conformance.Tests:/*/*/AzureNotificationFixtureReleaseTests/InstalledNotificationRegistrationRefusesPopulatedFixtureSettings:3"] =
            "b4b63f852ae2456e630a86e2080574d9c61fbb92d9d11f2c97d9d56edfc49c1d",
        ["SecretKit.AzureKeyVault.Conformance.Tests:/*/*/AzureNotificationFixtureReleaseTests/DeniedNotificationReadRequiresBoundUnchangedState:4"] =
            "89bf924b00b1e26453217c976b31f9b4bab4a90307b3c5ba149d3f710819f7d5",
        ["SecretKit.AzureKeyVault.Conformance.Tests:/*/*/AzureVaultFixtureProvisionerTests/SignedDeliveryRequiresBodyToMatchDeclaredLength:3"] =
            "cca0025349910888821313c9f9af97e8d43c8514d764b54cefc9c79b1d5a6328",
        ["SecretKit.AzureKeyVault.Conformance.Tests:/*/*/AzureManagementOperationNativeCaptureTests/NotificationWebhookAuthenticationNativePairRoundtrips:2"] =
            "e38e5b9e7c8fecc865a5182c8bed5c91b7b7a8fd1bb8fcdd90ff6cd30f246ebd",
        ["SecretKit.AzureKeyVault.Conformance.Tests:/*/*/AzureManagementOperationNativeCaptureTests/NotificationWebhookAuthenticationNativeReadDoesNotSupplyMissingAuthority:5"] =
            "dd8dab16b77d103667f9541df4f18d031d5d212c9e193261972d655523d4cb73",
        ["SecretKit.AzureKeyVault.Conformance.Tests:/*/*/AzureManagementOperationNativeCaptureTests/NotificationWebhookAuthenticationNativeReadReturnsActualFieldsNotRequestedPair:2"] =
            "bce67942c19003a93f2284406cbc54f81b9cb48fbb39c3a54c7e9bf34b6231c5",
        ["SecretKit.AzureKeyVault.Conformance.Tests:/*/*/AzureNotificationFixtureReleaseTests/NotificationObservationRejectsEvidenceOutsideTheArmedWindow:6"] =
            "66f66cdd68502bb2c9ad8ff250553242af3266e464f02ca5c9d9397b7285c67f",
        ["SecretKit.AzureKeyVault.Conformance.Tests:/*/*/AzureNotificationFixtureReleaseTests/MutationObservationRequiresEvidenceStrictlyAfterItsBaseline:7"] =
            "aeabf1a5429bd0b0c6fa7428a98dcaca0efaae54c0fbcda33b0f792d753eb6f3",
        ["SecretKit.AzureKeyVault.Conformance.Tests:/*/*/AzureNotificationFixtureReleaseTests/NotificationDeleteRequiresConsistentScopedExclusionIdentity:6"] =
            "9082cb9aa30a803c877f3f782285278341d5f9a12c717f90d96f07c309d126be",
        ["SecretKit.AzureKeyVault.Conformance.Tests:/*/*/AzureNotificationFixtureReleaseTests/NotificationReadRequiresDisjointScopedDeliveryAndExclusionIdentity:4"] =
            "5b42ad757045e2a8f7d32e016c0fd06fba63c36b04b5adbad2cbac49f1ca4840",
        ["SecretKit.AzureKeyVault.Conformance.Tests:/*/*/AzureRoleFixtureReleaseTests/FailedReleaseDoesNotMaskPrimaryRolePrepareFailure:3"] =
            "c33ba63835ad24c8f3a3f8a91f53e3f2bf61355e08bd86eb30da188226a30a9e",
        ["SecretKit.AzureKeyVault.Conformance.Tests:/*/*/AzureNotificationFixtureReleaseTests/OriginalPreparationFailureReleasesOnlyOriginalSelector:10"] =
            "70cdcc73350837cfd29bdf4f8825d0e02822d9cbb874410dd10c6d850c83ac9b",
        ["SecretKit.AzureKeyVault.Conformance.Tests:/*/*/AzureNotificationFixtureReleaseTests/OriginalHandlerRequiresClosedDrainedExactOwnedAbsence:16"] =
            "a7900245f34966f981cddd9ed7a7a729494e261d930cd5a1249e97d43f7cd0e8",
        ["SecretKit.AzureKeyVault.Conformance.Tests:/*/*/AzureManagementFamilyTests/RemovedSubscriptionRequiresAnExclusionForEveryConfiguredEvent:1"] =
            "78f1df775594009525f242c51666aae6c88a5a6587c9da7b75c6e29349d41994",
        ["SecretKit.AzureKeyVault.Conformance.Tests:/*/*/AzureVaultFixtureProvisionerTests/StatusUnknownNotificationUpdateHistoricalFlushRetryClosesBeforeReleaseMeasurement:2"] =
            "df1271751ea615b10bf1b8a5f48e9a652b8585042b927f3a75abd94cef92652f",
        ["SecretKit.AzureKeyVault.Conformance.Tests:/*/*/AzureVaultFixtureProvisionerTests/StatusUnknownNotificationUpdateIndependentHistoricalFlushRetryClosesBeforeReleaseMeasurement:2"] =
            "6c45cacbf83f48ca5b226fcaaf967fbfb75d339f2c88ca40b675a2cba91d6917",
        ["SecretKit.AzureKeyVault.Conformance.Tests:/*/*/AzureVaultFixtureProvisionerTests/StatusUnknownNotificationUpdateCancellationHistoricalFlushRetryClosesBeforeReleaseMeasurement:2"] =
            "907dfc7837bc5691e752d549604a7a9902bc9e5b85d45d4824413ba1c7718a09",
        ["SecretKit.AzureKeyVault.Conformance.Tests:/*/*/AzurePropertyCleanupTests/LifecycleStatusCleanupRequiresCompleteActiveAbsence:4"] =
            "36742eaf2f4899101052530bf5a9537da3ba4b0985176949a80442baa1eb5df5",
        ["SecretKit.AzureKeyVault.Conformance.Tests:/*/*/AzurePropertyCleanupTests/DeleteStatusRequiresExactDeletedSecretEvidence:8"] =
            "5a60148a9ac5675cf0df2bf84261b81e1de59d1219a63e0da6e1ba287979e02d",
        ["SecretKit.AzureKeyVault.Conformance.Tests:/*/*/AzureRecoveryPreflightTests/SelectedRecoveryRequiresAnExactDeletedSeed:5"] =
            "1dd23b7d54007f4b4ec57b3b3091782f2f9087c35366e9ebee04d50d43f53d8f",
        ["SecretKit.AzureKeyVault.Conformance.Tests:/*/*/AzureBackupRestoreWitnessTests/RestoredVersionMatchesOnlyTheSelectedVaultAndSeededMetadata:6"] =
            "26fecb63539c66692b0076df47ac40f6a054620bd0f6612c22d523577a9435cc",
        ["SecretKit.AzureKeyVault.Conformance.Tests:/*/*/AzureRestoreInventoryTests/RestoreRequiresCompleteInventoryOfTheExactDestinationSecret:10"] =
            "72ca9228982a68732bf23880c6373f51502c27781c55fb3790201693183249e7",
        ["SecretKit.AzureKeyVault.Conformance.Tests:/*/*/AzureRestoreInventoryTests/AppliedRestoreDoesNotDeleteAnUnverifiedDestination:5"] =
            "cb2f861950e255264d19dd68fb985215a6edfb6f0c5e147d469c10901938f71a",
        ["SecretKit.AzureKeyVault.Conformance.Tests:/*/*/AzureRestoreInventoryTests/RestoreCleansUpSourceWhenOnlyFirstSeedSucceeds:1"] =
            "84326f900d2a6d1506d4cdbb4fa88da5be4046284d7738552074d5b686534616",
        ["SecretKit.AzureKeyVault.Conformance.Tests:/*/*/AzureRestoreInventoryTests/RestoreDoesNotDeleteSourceWithoutExactAcknowledgedSeedInventory:8"] =
            "1d1bb4d5343da2b96cdd8927427695d3c05a1d92b5e95157558a2f3b265998dc",
        ["SecretKit.AzureKeyVault.Conformance.Tests:/*/*/AzureRestoreInventoryTests/RestoreRejectedBeforeDispatchDoesNotDeleteDestination:2"] =
            "b62e4a74b36f42d78155bf83033398a91cafda45749d793b417984babdff9f45",
        ["SecretKit.AzureKeyVault.Conformance.Tests:/*/*/AzureRestoreInventoryTests/RestoreWithoutAnAcknowledgedResponseDoesNotDeleteDestination:2"] =
            "da98d8bc27df4ced4ed7e714a863d91ba4919b5a8065de78116e097297aac011",
        ["SecretKit.AzureKeyVault.Conformance.Tests:/*/*/AzureRestoreInventoryTests/RestoreDeniedByProviderDoesNotDeleteDestination:1"] =
            "61cf898d00c4b4c837128a5c0fb36cd4d575029b7145116dd0d5dcd689326f16",
        ["SecretKit.AzureKeyVault.Conformance.Tests:/*/*/AzureRestoreInventoryTests/BackupWitnessCleansUpItsAcknowledgedSetupRestore:1"] =
            "f26bc11062a453b39bf0523cf99bd55f2b2caa0c4e804e8bbae74871a7252bef",
        ["SecretKit.AzureKeyVault.Conformance.Tests:/*/*/AzureRestoreInventoryTests/BackupWitnessWithLostSetupRestoreResponseDoesNotDeleteDestination:1"] =
            "818b5a285468dda9ee2eb5421d10cbb626d5cc297a477d45d02f324c08e32526",
        ["SecretKit.AzureKeyVault.Conformance.Tests:/*/*/AzureRestoreInventoryTests/RestoreCleanupRequiresCompleteDestinationAbsence:2"] =
            "5573c130e0c2e9a6bf86d822a9b7aa3d53bfdf441b6eab93bfbcdbc93d31fb31",
        ["SecretKit.AzureKeyVault.Conformance.Tests:/*/*/AzureClientObserverCoordinatesTests/ExactReadRequiresIndependentObserverCoordinates:6"] =
            "f64a8b1726b6581ba99d4a01f980178b7e6e8853d18fe7f3a32576037e64d459",
        ["SecretKit.AzureKeyVault.Conformance.Tests:/*/*/AzureClientObserverCoordinatesTests/InvalidSeedMustNotReturnSelectedMaterial:6"] =
            "99acc4d7154cd585fd0e74504321a487e283c993e719a11696a6601426288454",
        ["SecretKit.AzureKeyVault.Conformance.Tests:/*/*/AzureClientObserverCoordinatesTests/VaultInventoryRequiresExactIndependentBaseIdentifiers:5"] =
            "56ad0af81f2462f20ff6ce79a53b7c78cf6b68347a1504b266fa46dd795def93",
        ["SecretKit.AzureKeyVault.Conformance.Tests:/*/*/AzureClientObserverCoordinatesTests/CleanupDeletesOnlyIndependentlyVerifiedFixtureNames:12"] =
            "c19e662734434ae7ab22bb6468c17b0656fbaec02c025f08494c947134b69289",
        ["SecretKit.AzureKeyVault.Conformance.Tests:/*/*/AzureAuditEffectValidationTests/DeadlineRequiresSelectedTriggerInExactQueryWindow:5"] =
            "bf56784299ae39316a43f677f59f86656c02ebac79460e000459972348fa18c4",
        ["SecretKit.AzureKeyVault.Conformance.Tests:/*/*/AzureRoleFixtureProvisionerTests/AuditNonReturningQueriesRequireExactIndependentTrigger:11"] =
            "6fe536bec360b70cace630e1bea94739824530ca115e0658ac7e677b89504c99",
        ["SecretKit.AzureKeyVault.Conformance.Tests:/*/*/AzureRoleFixtureProvisionerTests/AuditOriginalHandlerUsesSourceOwnedOriginalSetAndStrictRelease:1"] =
            "2c6ebd0a09d6120e97102f5c9998f84527e695ea3de64bd9ec1c3dbe437e90de",
        ["SecretKit.AzureKeyVault.Conformance.Tests:/*/*/AzureRoleFixtureProvisionerTests/OriginalRoleMutationReportsPermissionObservationWithoutPrincipalAuthority:3"] =
            "cb3c19d1877e9135793773ff2b154520afc4195dfa939c94a79ebf508a49f7d3",
        ["SecretKit.AzureKeyVault.Conformance.Tests:/*/*/AzureRoleFixtureProvisionerTests/OriginalRoleMutationRequiresNonOverlappingObservations:2"] =
            "2dc3a0b4555eecfdc4b1efb3533825c5aa2644fcd9e75184250227faedbb3c7b",
        ["SecretKit.AzureKeyVault.Conformance.Tests:/*/*/AzureVaultFixtureProvisionerTests/OriginalPolicyHandlerUsesNativeServiceWitnessAndOriginalCleanup:5"] =
            "2a9ae665199e8ec8a7325f41152db3716bdb938e925f245aca1f8e1eb947c239",
        ["SecretKit.AzureKeyVault.Conformance.Tests:/*/*/AzureVaultFixtureProvisionerTests/OriginalPurgeStatusRejectsObservationsBeforeTheBaseline:2"] =
            "d11d54ffad6790d7ad0d1d6237d87562dd53668b3511598bd36709f92ab85d7d",
        ["SecretKit.AzureKeyVault.Conformance.Tests:/*/*/AzureVaultFixtureProvisionerTests/OriginalPurgeStatusHandlerJoinsIndependentStateAndExactOwnedAbsence:2"] =
            "e902f26c6d26791816ed5d8fce4804de86dad19aff60f56722ffa97d0569b068",
        ["SecretKit.AzureKeyVault.Conformance.Tests:/*/*/AzureVaultFixtureProvisionerTests/StatusDeniedPurgeStatusRowsRunOriginalDeniedHandler:5"] =
            "7c75be13b52a4dec1f28174ad466a177536d510c5a12ec3e0fc5a7fb78bfad2e",
        ["SecretKit.AzureKeyVault.Conformance.Tests:/*/*/AzureVaultFixtureProvisionerTests/OriginalGetVaultRequiresUnambiguousIndependentProvisioningState:5"] =
            "8eaa8a3257e31cf7e55a0b1fe0dde7824a5297e9fb7f6dbfeac3274f720ee01a",
        ["SecretKit.AzureKeyVault.Conformance.Tests:/*/*/AzureVaultNotificationEffectValidationTests/SingleDeletedVaultRequiresExactIndependentMetadata:8"] =
            "4f69453d18c4a756a35d791c715931301009876bf3548405160585253f600bb9",
        ["SecretKit.AzureKeyVault.Conformance.Tests:/*/*/AzureManagementFamilyTests/WebhookEvidenceCannotReuseAnEventIdForDifferentTypes:3"] =
            "c12e636385cf7dc43df15fb49a325938172a8f400bc89592939b406cce274d4f",
        ["SecretKit.AzureKeyVault.Conformance.Tests:/*/*/AzureRoleEffectValidationTests/SuccessfulMutationPreservesUnrelatedAssignmentInventory:6"] =
            "4d110680082fab7ffda92f8c36265399be2753f34f349a4b9bee243bfd43d738",
        ["SecretKit.AzureKeyVault.Conformance.Tests:/*/*/AzureRoleAdministrationCollectorTests/InjectedDeadlineIsBoundedWithoutSleepingOrPropagationPolling:9"] =
            "736132b8508aca69f3a9a3bca9ffddd002b02fcd5cc4c3d856a5fae47cb6369d",
        ["SecretKit.AzureKeyVault.Conformance.Tests:/*/*/AzureVaultAdministrationCollectorTests/DeferredTimerCannotExtendTheArmedMetadataWindow:6"] =
            "2b758acfff8555a11bb04d8aa5288c99588a5450aa1c2fb09f8a755d81bb4cac",
        ["SecretKit.AzureKeyVault.Conformance.Tests:/*/*/AzureManagementOperationStatusCollectorTests/CredentialAcquisitionCannotExtendTheArmedStatusWindow:6"] =
            "d0037cf63268147a2c370107d840d97b05325d2a3619b62861b5700f4d3b69e2",
        ["SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalStaticFamilyTests/AppliedUpdateRequiresChangedValueAndIndependentVersionAdvance:6"] =
            "fb4f0ec966b6beaa7d5b73039b471655b139153eb374f10669dc74af76749329",
        ["SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalStaticFamilyTests/(StaticChangeRequiresOriginalReceiptAndSettledApproval|LostWriteCannotSelectUnchangedMaterialAsProof|StaticMutationRequiresIndependentStateAndOwnedCleanup):56"] =
            "17fb17eae3dbc7554f2e1cd7d04f53b50acc378e03efa9296ad5b9fb6473f536",
        ["SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalImportPolicyFamilyTests/FolderDeletionRequiresOriginalIdAndNameToBeAbsent:2"] =
            "11a4a7dd233449a70ba3dd3952800fe257ff39d951310d9139a085277efa4233",
        ["SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalImportPolicyFamilyTests/FolderCleanupRequiresOwnedDescendants:24"] =
            "de21e75fc6aaa9ae645636c52c1df6e5210961433418ce3b696b214d5f0fb559",
        ["SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalProjectFamilyTests/ProjectProjectionsRequireBoundRolesAndIds:13"] =
            "05c91ea8626523ccb269cefa1f53948e0763df480cb4da3bb935e910e5d46d84",
        ["SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalImportPolicyFamilyTests/ValidationCleanupNeverReplaysAnUnsettledRuleDeletion:5"] =
            "95598f3283bc43d53b5cde151bb929f5cab5df2f55a4c50b46257058b0fa0c45",
        ["SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalProjectFamilyTests/UncertainRemovalCannotReplayDuringCleanup:2"] =
            "d4beefa1e35bfde59bf5c2d57222af82aa2eff412adfccafd3241d39bc0a7d6f",
        ["SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalProjectFamilyTests/OriginalOrganizationGroupSetupRequiresAcknowledgedOwnership:8"] =
            "a6514cffabece774234428fb4d4f070a4947d84ab6ba1adc68d49c336c6f93cd",
        ["SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalProjectFamilyTests/PermanentMembershipRequiresOnlyTheSelectedRole:10"] =
            "22b193ce2ef0d6bd67e887c5efe264163ba7b5a3935c7ecff58bf124e57dbc3d",
        ["SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalProjectFamilyTests/OriginalProjectTemplateRequiresAcknowledgedOwnership:8"] =
            "9a6b82931e3aa055178fb126a9765bc75fac150cb29e84d4ec408860cd904d6e",
        ["SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalProjectFamilyTests/(OrganizationGroupOwnershipRequiresParentTopology|OrganizationGroupOwnershipNativeShapeUsesBearerContextAndScopedCleanup):14"] =
            "14a7b5422708efe2b9b4dee874ebf2b281552fc4f2b8bfb878188fadbeceb16f",
        ["SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalImportPolicyFamilyTests/SelectedValidationInventoryRequiresCompleteAndDistinctRules:8"] =
            "4c113269f1fa76809ed5dca8df94d51e41d1e03509c2c9ce4035f71da37498a1",
        ["SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalAuthenticationFamilyTests/RevocationRequiresUnaffectedRuntimeAccess:10"] =
            "c632ecf1e530193f72ca56199bbb8cadbd9532bcced870141159a5f5cd3b8e9f",
        ["SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalGovernanceFamilyTests/GenericAuditSetterRequiresIndependentEvent:12"] =
            "70bf5db080a75c05240afab1ae544ae3c675471633e0dfe0b52140c817e5ebe6",
        ["SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalIdentityAuthenticationFamilyTests/KubernetesAttachInterruptionRequiresConstructibleRequest:11"] =
            "77d5346bd4bfa900cbe3c4a8753626bb7199b12205bfaad7cd8ae4599b380d9e",
        ["SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalPermissionFamilyTests/TemporalPrivilegeCleanupRequiresSettledOwnedAttempt:39"] =
            "83e6f4541e9d425ae2f3bb03a1f73e58afd084885b35fd0b76473b8df31331a2",
        ["SecretKit.AzureKeyVault.Conformance.Tests:/*/*/AzureRecoveryPreflightTests/LifecycleCleanupRequiresSettledOwnedVersions:25"] =
            "a9a9e40c5ab4fee251f451cccc04c78061d2266bc2af7721507092d4d236f7a7",
        ["SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalImportPolicyFamilyTests/TagCleanupRequiresAcknowledgedAndIndependentlyVerifiedIdentity:8"] =
            "14319a78cc2b5d8be6e9c4fe4ef11a64fb8ea398320c8fe28ade7c0c7979a0d1",
        ["SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalImportPolicyFamilyTests/EveryOrganizationVariantAndCaseUsesItsTypedBranch:1"] =
            "65681dc3368658d84e550f2bb8f734a2e0fd72cec0b132878fbf2beff10d977f",
        ["SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalImportPolicyFamilyTests/EnvironmentCleanupRequiresAcknowledgedAndCorroboratedIdentity:9"] =
            "8d2db332adcca212c7234b71ac397e5adbc19fd0381ce34adceca13815063f38",
        ["SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalImportPolicyFamilyTests/EnvironmentObservationRequiresExactConcealmentAndDeletedMetadata:4"] =
            "9d6d6688224e1eb30ffbf0f503174d8332e347c6609a6357a836edbe45ccb337",
        ["SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalImportPolicyFamilyTests/ImportDeletionRequiresExactAbsenceAndEmptyOwnedDestination:3"] =
            "dd41705448df4823d94c43cf2470f630197f8cfc4cf97dc72a0201d14429b3e1",
        ["SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalImportPolicyFamilyTests/ImportedGroupOrderDistinguishesEnvironmentsSharingAPath:2"] =
            "8e9ead46c5effa821f8ba0e2fdf845a4bcad5393dce0b464434f6dc072643628",
        ["SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalImportPolicyFamilyTests/DestinationContractGapStaysUnavailableAfterActualSdkObservation:8"] =
            "e0bfe3d4e20b2aa605de6187da173b548fd59a99ca2393f9ba5f91454eb96617",
        ["SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalImportPolicyFamilyTests/SuccessfulImportDoesNotCertifyPrincipalsOrDeployedApiRevision:1"] =
            "2e43537b2f7e2c6bb36134e0ef49a6352a7bc69585006bb033a11406b23dbaaa",
        ["SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalImportPolicyFamilyTests/ImportEffectObservationRequiresExactIndependentSeedInventory:3"] =
            "8cb81b1dda744144d1020bc779a2b63db69eb589e2be1696c817ab7e6360ddf0",
        ["SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalImportPolicyFamilyTests/ImportEffectObservationRejectsAReplacementInThePostRemovalInventory:1"] =
            "f141010197b4490eca327172be9efc6b2a69038b625376bb1db6c17ba66a95b6",
        ["SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalImportPolicyFamilyTests/UnacknowledgedImportRemovalRequiresConfirmedDestinationCleanup:3"] =
            "c01c3186252992770bb4e3b1727a88920e77f9240cd140f7e724e1d8843627ff",
        ["SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalImportPolicyFamilyTests/SelectedImportObservationRejectsContradictoryConfiguration:4"] =
            "ebcd5482a68ce09f7519d93c372b37069abda87c62d7f35ad4dd2d5831d7e2e8",
        ["SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalStaticFamilyTests/BulkDeletionPreservesUnselectedSeed:2"] =
            "0b93188e15aaba4a9acdc250d59ebc162f54592c6fa201b1196ba4078c3eec32",
        ["SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalBulkAuxiliaryEffectTests/IneligibleBulkRecoveryCannotAuthorizeStorageRemovalOrDropRegistration:3"] =
            "01a10caaa11f5c4153bfb0174ce1200dafadacccb3059356fd3d7ce05501637c",
        ["SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalBulkAuxiliaryEffectTests/RejectedBulkRecoveryRetainsPrimaryDiagnosisAndOwnedStorage:3"] =
            "032fa5667bed498307459b4289d1d67de35d5b4c1d9247fb362abaccc1a66264",
        ["SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalBulkAuxiliaryEffectTests/NativeBulkAuxiliaryChecksScopeBeforeProtectedBaselineOpen:5"] =
            "701c0a8d53536a7250650c34a0d944bb8e76e08cccb03242599e79b057a0ab95",
        ["SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalBulkAuxiliaryEffectTests/ChangedBulkStateAfterRecoveryInvalidatesReleaseAtRemoval:2"] =
            "e3049746db30ca7dffeaccc5023948b03ea0306ed37d3c650e24a80738579347",
        ["SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalBulkAuxiliaryEffectTests/BulkRecoveryCannotRewriteSettledFactsOrContradictReceipt:6"] =
            "f7cec987397bb08e56dfd762cc2ae0a3ece804bc5e792a62a41640bdc7b5b8d5",
        ["SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalBulkAuxiliaryEffectTests/FormerDestructiveBulkCloseCannotRemoveOwnedStorage:1"] =
            "8a750ab465176d83f7b514c80a55951f3b16afcead47baf9b0fda85367231788",
        ["SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalBulkAuxiliaryEffectTests/DirectBulkRecoveryAndReleaseHttpBoundariesEnforceSingleUse:1"] =
            "7ee3b13076d3623e983f7c6cc0b7341300c03ebf3edfe41ef41db9d76a22685e",
        ["SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalBulkAuxiliaryEffectTests/IndependentStoragePermissionAndTerminalFaultsCannotPass:18"] =
            "e29e4a40ddce5587308bf338be6b1c64972cfcd16b8fe30a896dd82c2fc20bcd",
        ["SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalBulkAuxiliaryEffectTests/HostRejectsUnboundDirectInjectedSourceEvidence:10"] =
            "b6cad0c0a43a4e0067ceda2c461cd01c2264888a34d9d39d5efc56a2ff5e4a86",
        ["SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalStaticFamilyTests/BulkCreatePersonalInterruptionRequiresAReachableSendBoundary:8"] =
            "268de0e2d320a14a7116fd624a8bfcd7787a0ec6c90b1a3d63b8242b27f3c1e9",
        ["SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalStaticFamilyTests/BulkCleanupRequiresEveryOriginalItemToSettle:35"] =
            "197025fa62ed70249f9525d9686a5bedae469eb37014c08337c15bfb1e71f4e6",
        ["SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalStaticFamilyTests/AppliedBulkResultRequiresARealTransition:3"] =
            "ff98bdc0e2324c8aff8627cba0b5e3473adbdc933f90aefe2dd5fb6b8f4c123c",
        ["SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalStaticFamilyTests/StaticFolderCleanupRequiresVerifiedIdentityAndConfirmedDescendantAbsence:9"] =
            "1b9debcdb2d84d3fd3f6fbb8c4d957cc827bb89e04267bd9aca4739d348f9a07",
        ["SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalStaticFamilyTests/ImportedReadRetainsSourceUntilDestinationRemovalIsConfirmed:10"] =
            "bafac1429e4f375f273f00daceac654eb088e6a83b633fc03d24d334b789844c",
        ["SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalStaticFamilyTests/(PinnedReadRetainsUnsettledSetupWithoutReplay|PortableReadSelectsExactVersionResolutionAndSource|ReadStillRequiresIndependentStateAcrossDispatchBoundaries|ScopedInspectionDistinguishesSelectedMetadataFromIncompleteListing|InventoryRequiresFullIndependentStateAndDownstreamAccess|NativeReadRequiresQualifiedRevisionAndIndependentExactScope|NativeInventoryRequiresIndependentRevisionsAndExpectedCoverage):108"] =
            "dfd3a74266922e98bc0d0ff1a276a8ba04a96e0f41cbd0076acffca7667e798d",
        ["SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalImportPolicyFamilyTests/ValidationDeletionRejectsASameNameReplacement:2"] =
            "a51c3ac3bbad48d4527cc80cf2ee0698f68aef360de0f325fca66352daff7d4a",
        ["SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalImportPolicyFamilyTests/ValidationCleanupRequiresUnambiguousExactOwnedIdentity:7"] =
            "a6156b7daa288dbf06d8fb0715974323ff0a0b2f14fb5e6d82afbe3a9cc5b3b6",
        ["SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalImportPolicyFamilyTests/ExactEventBarriersRetainReceiptsAndNeverReplay:6"] =
            "617add7a0168b5e814b7f316fd6491f772dc91bef379f21b0de01d3ab724df12",
        ["SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalStaticFamilyTests/PortableInventoryRequiresExpectedVersionsInBothLists:3"] =
            "b4a01fd2fb88f92ed546fa54357480e5652e6312593510833bdc098b7a2ec096",
        ["SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalLifecycleFamilyTests/DynamicDeletionRequiresOriginalIdToBeAbsentFromInventory:2"] =
            "314b807702198ce53410b639eae011f7af12736e279f1a2cc1e0389f2728b9d7",
        ["SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalLifecycleFamilyTests/DynamicCleanupRequiresAcknowledgedDefinitionIdentity:4"] =
            "baa6c8ccc614a263fa2982362339720f2c3abdca7d59d05f6be33b4efe071e38",
        ["SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalLifecycleFamilyTests/LifecycleFolderCleanupPreservesPendingDiagnosis:4"] =
            "68e607c8ff712ca7ee2a3fcbde27c648f5f9977f148797926732e2c511d5224e",
        ["SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalLifecycleFamilyTests/LifecycleFolderCleanupRequiresVerifiedIdentityAndExactAbsence:6"] =
            "407e5be2bea0156d87d4672799d4d7a331fb21cacb000799ac05f0ac868d0f69",
        ["SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalLifecycleFamilyTests/DefaultDatabaseRotationFixtureRejectsIndependentMismatchAndFailedCleanup:14"] =
            "22a5d745a5050e8fef80041ceb6d86c46ff0a485da3628669598d2a70d55f589",
        ["SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalLifecycleFamilyTests/DefaultDatabaseRotationFixtureUsesTypedManagementAndRemovesOwnedConfiguration:3"] =
            "0664e81e007695dc1c6942e1f80273d970210dc300af18a86f6c3fbacbfe896a",
        ["SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalLifecycleFamilyTests/RegisteredDefaultRotationPreservesDiagnosisOnBackendCleanup:4"] =
            "a7cd0bae80a23f5c86cc6619ebe970773768ee8cf4d7b397f4f057aa627b5d25",
        ["SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalLifecycleFamilyTests/LegacyGetTokenCancellationRequiresTheDeclaredSessionState:12"] =
            "b0af6ccdd853a697ba61afe50dc680acbab9e78c7fce03b996ce3185ad4d5721",
        ["SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalAuthenticationIssuanceOriginalTests/DeniedProofPacketMustMatchBeforeFixtureSetup:2"] =
            "01a6ec2d7c413da1556ee7ac810cbb6527f85f5879c142ea70b413be3f246ae5",
        ["SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalAuthenticationIssuanceOriginalTests/PendingRecoveryCannotAuthorizeIssuanceRemoval:2"] =
            "c64b487615d3433bc0b78236629f660e5821913d65f7cb86c4a8bd42a9495f56",
        ["SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalAuthenticationIssuanceOriginalTests/RejectedIssuanceRecoveryRetainsPrimaryDiagnosisAndOriginalLogin:3"] =
            "6edbd473e913cda2e388ebabee286c24bda65e1a48a3b1e3ea435dc227076a29",
        ["SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalAuthenticationIssuanceOriginalTests/NativeAuthenticationIssuanceChecksScopeBeforeCapabilityBearingReserve:5"] =
            "a0067ea1906b86187d0a4efd8f30fd62a575632d8c19d820f31f954528e8baad",
        ["SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalAuthenticationIssuanceTests/IneligibleIssuanceRecoveryDoesNotIssueDestructiveAuthority:7"] =
            "6bb13e344e3be1a6d73a9ba293e92b090e8c995c2858126205b30ce22b4437b2",
        ["SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalAuthenticationIssuanceTests/ChangedIssuanceStateAfterRecoveryInvalidatesReleaseAtRemoval:2"] =
            "491aea468ed754f97f03f6288ac3307c15fada236f659791dbcc1055a9880ac8",
        ["SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalAuthenticationIssuanceTests/IssuanceRecoveryCannotRewriteSettledFactsOrContradictReceipt:7"] =
            "752a4484a1df78c0bf282c93ba3fb72284e64091fd508851582687ba499f41d2",
        ["SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalAuthenticationIssuanceTests/FormerDestructiveIssuanceCloseCannotReleaseAnOpenedRoot:1"] =
            "056a0ddb0db1112bb44e080e4992b3c2ce52819c4ad6539f6dd5aeb6c580ed05",
        ["SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalAuthenticationIssuanceTests/DirectIssuanceRecoveryAndReleaseHttpBoundariesEnforceSingleUse:1"] =
            "5763684d25d6531947e1ea003ba5fad6fdfea45b0dd829d002672ee1332919f7",
        ["SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalAuthenticationIssuanceCalibrationTests/PrivateSourceRejectsRebindingOrReplayBeforeProviderDispatch:6"] =
            "0c719b646cbd8ad4b69f66d0bb370eaf305461b99165e24db1403f8c19b85ca9",
        ["SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalAuthenticationFamilyTests/CanceledRevocationCannotPassFromAnUnfencedSnapshot:1"] =
            "cc5175eb6cc27a3b0b27531773784e55576eb8e02013c124941e2f7d3ddc20ac",
        ["SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalAuthenticationFamilyTests/RevocationRequiresExactlyOneIssuedInventoryRow:2"] =
            "c09d2ed24d871c348ed197f4cf9a3da8680ba4e9e6323bb55bfc8ead9d0526e8",
        ["SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalAuthenticationFamilyTests/UniversalLoginAdmitsCoordinatesBeforeFixtureSetup:12"] =
            "105f898828e7919c1dba1f35d2ce0bb12cb188a4f8e38d082f5e507c6032e9be",
        ["SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalIdentityAuthenticationFamilyTests/CloudAttachInterruptionRequiresConstructibleRequest:11"] =
            "f63f450ac66c65762ade0a846d9ae10d9975a6cec7ceebeb376488d4420e1f62",
        ["SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalIdentityAuthenticationFamilyTests/SpiffeAttachInterruptionRequiresConstructibleRequest:14"] =
            "23a421c933de24c0085f27737d3c8a4fcc8fc91e518385ca51f4e74fdba6c1f4",
        ["SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalSpiffeRefreshGateTests/RejectedSpiffeRecoveryRetainsPrimaryDiagnosisAndOwnedResources:4"] =
            "8124ff5f1f4fd2cb849c180c935033c0dbb17a2499c2d9c861f0345542b8e3ef",
        ["SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalSpiffeRefreshGateTests/ForeignSpiffeIngressCannotAuthorizeCacheRemovalOrDropRegistration:1"] =
            "ce50e702fb633a3bd53bf4f444daacdd17de035462944d379ba5525dd9a9609f",
        ["SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalSpiffeRefreshGateTests/NativeSpiffeRefreshChecksScopeBeforeCapabilityBearingOpen:5"] =
            "db60197809ff2816d4323d03092887bbb04e5f6bcc27de68f1cf796f9a19b04b",
        ["SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalSpiffeRefreshGateTests/ChangedSpiffeStateAfterRecoveryInvalidatesReleaseAtRemoval:2"] =
            "51130e96eb4228310d327e3bce45754a71dfbe14bdeb91fbd7b8fccf10ee1cd0",
        ["SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalSpiffeRefreshGateTests/SpiffeRecoveryCannotRewriteSettledFactsOrContradictReceipt:5"] =
            "13410bd186699fe799ce8835fd5c8c708129ab868453606880953c2438e28191",
        ["SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalSpiffeRefreshSourceTests/FenceRejectsLateSameIdentityIngressAndCannotHideItInCleanup:1"] =
            "962561ce2f5faf9864964be2d2f58989efaf658a413de08d138f9a78724fab06",
        ["SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalSpiffeRefreshSourceTests/FormerDestructiveSpiffeCloseCannotRemoveOwnedCacheOrTokens:1"] =
            "bf2d641a39cb6d6be78e9bd6e9b8119ec01ba24ae554f0c020e5eec407e5ac59",
        ["SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalSpiffeRefreshSourceTests/DirectSpiffeRecoveryAndReleaseHttpBoundariesEnforceSingleUse:1"] =
            "24bda16073ad6f565da0c315ae5805b361f02a5442b647c8cd561bc65685d406",
        ["SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalSpiffeRefreshSourceTests/LostSourceReplyStillClosesRootWithoutReplay:2"] =
            "0a65cf653b2839bf79345c481e2df4fc9e12d5a0b66aa24b2dcb06a2342255f5",
        ["SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalProjectFamilyTests/CleanupRejectsAProjectIdSubstitutedUnderTheOwnedSlug:1"] =
            "84d9b66756543e0efd705a541c135a117696817f08405464e1d577fb76ba8790",
        ["SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalWorkloadTransitionEffectTests/IneligibleWorkloadRecoveryCannotAuthorizeResourceRemovalOrDropRegistration:5"] =
            "8891cc7660c5bb94aabb1ed0ba782a74b62e331c14037537450cff7806c52bbd",
        ["SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalWorkloadTransitionEffectTests/RejectedWorkloadRecoveryRetainsPrimaryDiagnosisAndOwnedResources:2"] =
            "52f0e944d92c9c46b774d3cbe51aa13f09eab3e2440ccda3352bc09d16922036",
        ["SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalWorkloadTransitionEffectTests/NativeWorkloadTransitionChecksScopeBeforeCapabilityBearingReserve:5"] =
            "ca715b067bc1cee67e70469c0b53d13b14d30cc3a07119539f6965c465090213",
        ["SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalWorkloadTransitionEffectTests/ChangedWorkloadStateAfterRecoveryInvalidatesReleaseAtRemoval:2"] =
            "4557b41f653567caae261aba1bab616836ec6141bca4df00d07559876b98f99d",
        ["SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalWorkloadTransitionEffectTests/WorkloadRecoveryCannotRewriteSettledFactsOrContradictReceipt:5"] =
            "3bfacd9c08632751cd5bbb098511543bd3d2e50a0d81ff9a02e41283b1ea482e",
        ["SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalWorkloadTransitionSourceTests/FormerDestructiveWorkloadCloseCannotRemoveOwnedResources:1"] =
            "5fe4ad0d37be426827140fb07ade7ce20f8dc82075606d96dd216d0786a5580c",
        ["SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalWorkloadTransitionSourceTests/DirectWorkloadRecoveryAndReleaseHttpBoundariesEnforceSingleUse:1"] =
            "72d706e0169eecd26a6a08e6e8aac551e201c0fe48afa6178453e6ea9519b2f5",
        ["SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalWorkloadTransitionSourceTests/CollisionRecoveryCannotCloseAnotherOwnedRoot:1"] =
            "07585d909a36a56c050e6f9c9371db57afd12c793894b8170a002bdbbe8be902",
        ["SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalWorkloadTransitionSourceTests/OriginalRootCloseDrainsPreenrolledIssuerWithoutOpenReply:1"] =
            "533a6be1871d47b1db846eff5ff80d944ce4a3c1a7d7cc500934a9f2377360c3",
        ["SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalWorkloadTransitionGateTests/OriginalRoutesRejectIndependentCausalFaults:8"] =
            "1b0ce0acc6dd70352097f47c32b80e68664082353ea54fa32513678c1fa086a4",
        ["SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalAuthTemplatePermissionEffectTests/IneligibleAuthTemplateRecoveryCannotAuthorizeResourceRemovalOrDropRegistration:2"] =
            "0d1367c72714b64a553d55eca18928f7b60747a7638d7aecfaf70d6acc69337b",
        ["SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalAuthTemplatePermissionEffectTests/RejectedAuthTemplateRecoveryRetainsPrimaryDiagnosisAndOwnedResources:2"] =
            "f3e5c69e5b2f0c91e7943f1658859cfd239174663c8db62478617c77207abab0",
        ["SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalAuthTemplatePermissionEffectTests/NativeAuthTemplatePermissionChecksScopeBeforeCapabilityBearingReserve:5"] =
            "da3c2636226dade81ffdf6d0e252c077332bd2daf23f410d1dfee55987d68ea0",
        ["SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalAuthTemplatePermissionEffectTests/ChangedAuthTemplateStateAfterRecoveryInvalidatesReleaseAtRemoval:2"] =
            "aa2bf62f086b5d5e48d0cedb0b33f44dcc68fa2cd5bacd833ff05da0208fde27",
        ["SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalAuthTemplatePermissionEffectTests/AuthTemplateRecoveryCannotContradictLiveOriginalReceipt:1"] =
            "c266e21e7ea3d9d89580794a2d911af4d5c4c86018abadedda2a452e471000ea",
        ["SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalAuthTemplatePermissionEffectTests/PersistedStateNotMutationResponseDeterminesSuccess:12"] =
            "9fee502cd1e14fe28be73daaf74454c4bad3d9f9152db00cb2abb2014161a075",
        ["SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalAuthTemplatePermissionSourceTests/FormerDestructiveAuthTemplateCloseCannotRemoveOwnedResources:1"] =
            "91977d7e8f596a6a21a616fd3d39fca5b074e3197b1dfa2fe9a0b0812ce03c1f",
        ["SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalAuthTemplatePermissionSourceTests/DirectAuthTemplateRecoveryAndReleaseHttpBoundariesEnforceSingleUse:1"] =
            "ca3192aa4f3808c82a366bfeffc8f588fc63c25bcbe064bba24fba80e228d190",
        ["SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalAuthTemplatePermissionSourceTests/OriginalRootRecoversCanonicalResourcesWithoutAnyOpenResponse:2"] =
            "81440adc0903a218c96739563c442ff20aa189e41934b69f5e992e951ae25639",
        ["SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalAuthTemplatePermissionSourceTests/CleanupFencesAndDrainsIssuerAdmittedBeforeLostOpen:1"] =
            "a3f5030380b499857b13cbef28707359f365ed7eb87e9f7053e502ceef29f2ec",
        ["SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalAuthTemplatePermissionOriginalTests/LostOriginalOutcomeReconcilesWithoutMutationReplay:4"] =
            "2bab8d9025c24355221b57dcba0a516b71093fee56ec372d8130850e9e430428",
        ["SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalGatewayInvocationTests/NativeHeartbeatMustWitnessThisInvocation:19"] =
            "fd140c7681955931d4fe695d8a9a0d922139742947b653300d45cb132c191ed3",
        ["SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalGovernanceFamilyTests/LostGatewayCreationDoesNotAuthenticateAnUnboundGateway:1"] =
            "dd49070e359f5b5453c6132b6381807e6c0cb0c7daaecac4af134824e8cdab84",
        ["SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalGovernanceFamilyTests/GatewayCleanupRequiresAcknowledgedIdentity:9"] =
            "306666843f6aceaff1cc90205e22542aefc65969e84523978fe4a999e43d516a",
        ["SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalGovernanceFamilyTests/AuditCleanupRequiresAcknowledgedScope:6"] =
            "d95b83a0371e7e96796ac8bfb333a6161988bbf0371d37a73f046bfca164994a",
        ["SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalAuditObserverTests/(AuditChannelBindsOwnedScopeEventAndCleanupWithoutRetainingSelectedTokens|SubstitutedAuditEventOrCleanupCannotBecomeMeasurement|AuditCleanupRejectsUnsupportedContractBeforeSetupToken):13"] =
            "6033e6a938bc845fc17ca150246b621ba9a49e6309f0d9fa34415fd773f5517b",
        ["SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalProjectFamilyTests/IdentityMembershipRequiresActualRuntimeAccess:7"] =
            "90107d5749d6d82ff8334e20edccc1d4be6e0eb6e377c8e4bcfaa72e5d565465",
        ["SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalProjectFamilyTests/GroupMembershipScenariosUseIndependentGroupAndPrincipalState:11"] =
            "c09ada69e2cc710bd0edfc49739dd7ec39edd886887bcf49e8b2f74da5ae4d72",
        ["SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalProjectFamilyTests/UserMembershipBindsSelectedPrincipalAndDownstreamRead:5"] =
            "ea8a0a0afb16908a671fd17a86d539177586d13eb7d9e361cad3eac869765ec9",
        ["SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalProjectFamilyTests/MixedPrincipalsMeasureBothMembershipsAndFreshAccess:10"] =
            "0f2ca874e1b44eaf783da431d5956939c1e4ae1798b1601ac2e11ceb7b7f967a",
        ["SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalProjectFamilyTests/OriginalProjectInviteObservesExactExplicitViewer:5"] =
            "882e00afe60fca5de4b111c0942c9527fdcca85d395e2578076f83c8904aaba4",
        ["SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalProjectFamilyTests/OriginalProjectGroupSeedRequiresAcknowledgedOwnership:10"] =
            "56a982e0ed59a4f22b040c8ebcf05d4fb4dab0ba801dc2066262632c70e26320",
        ["SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalProjectFamilyTests/OriginalProjectIdentityListsRequireAcknowledgedSeed:6"] =
            "5fc2575ab8976cd00be5e5a542eab78e6c2ba9b62acd35429c6dd45f7a17e42f",
        ["SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalProjectFamilyTests/ProjectCreationEnrolsObserverFromCreatorAndCleansWithoutReplay:11"] =
            "282833b30948c4ee70080910d6ccfa7016c5ca9b746ea78797b13a8b8568947f",
        ["SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalProjectFamilyTests/OriginalTemplateProjectCreatesRequireCorroboratedOwnership:7"] =
            "fb4ff3cf24b780d897c4f9036533c79e0dd5f1f7d49cde2db5c8a7cb6b4e6b69",
        ["SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalProjectFamilyTests/OriginalTemporalMembershipRequiresCorroboratedControlProject:3"] =
            "aafb10776289e17581d30b6a41413e426a52fe2c21ce9e061160c9da79fcca16",
        ["SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalPermissionFamilyTests/OriginalTemporalPrivilegeRequiresCorroboratedControlProject:3"] =
            "3b977cd98e277c02a35a60e7b12258acb6bbf1c02bd6b22dc869dc220f7b07a7",
        ["SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalScopedAccessEffectTests/OriginalScopedGroupProjectsRequireCorroboratedOwnership:6"] =
            "9204c34bda0a456a2aa1de8d92d79c799bd4f11528a59c84b9df5ea44dfd1a63",
        ["SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalScopedAccessEffectTests/OriginalScopedGroupsRequireCorroboratedOwnership:12"] =
            "6f9e0301c108dce27202d1de8bb6d16bf6085f968a1370d91d484c87ababf114",
        ["SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalScopedAccessEffectTests/OriginalScopedContrastIdentitiesRequireAcknowledgedOwnership:8"] =
            "049614993877aa306e66867d6eefab2002a91a364d1a7aa3e34e545d6553948a",
        ["SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalScopedAccessEffectTests/OriginalScopedReadRoleRequiresOwnedSeedAndGroupAbsence:13"] =
            "e32ad2d7e81287f10cd9b59847bc15109aa74cfb0addf8e7730ae777755e0498",
        ["SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalPermissionFamilyTests/OriginalOrganizationRoleRequiresCorroboratedGroupSeed:3"] =
            "725c785f20a323aed22e3e903135fedcbc510a4843e6c377440202f191db78c6",
        ["SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalIdentityAuthenticationFamilyTests/OriginalIdentityAuthenticationRequiresCorroboratedDeniedProject:3"] =
            "034d47007d0e2adcefcba5d0a906238020e4f91194385ecb41fbbb0f48d3327e",
        ["SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalIdentityAuthenticationFamilyTests/OriginalWorkloadRequiresAcknowledgedIdentityOwnership:7"] =
            "f69b06486558ef056f31fb5bcfb602e720c5a121553187f5abfb56e0679aeef7",
        ["SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalGovernanceFamilyTests/OriginalProxyRequiresAcknowledgedFixtureOwnership:12"] =
            "7651547290102729d62ff3a63749fc81a9e662d4dcb167ba72307342e6919ac8",
        ["SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalPermissionFamilyTests/OriginalRoleRequiresCorroboratedCreateOwnership:11"] =
            "19cf5bd4fbd6a9a6b335caba80ada4e2715dc56c6504b3d28a1a3c11dd911486",
        ["SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalIdentityAuthenticationFamilyTests/OriginalOrganizationIdentityMembershipRequiresOwnedOrder:13"] =
            "d9aa44863360253a6f954a4ce60da3d9f2fb0490d8346e67e5b6e23b8828e043",
        ["SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalIdentityAuthenticationFamilyTests/OriginalAuthenticationCanaryRequiresOwnedProjectRole:13"] =
            "4e171cc47e456e7668472cdcf5150bf0b3dfebb31baad666c59ae4e0cd12daec",
        ["SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalIdentityAuthenticationFamilyTests/OriginalOrganizationUserListRequiresUniqueMembershipIds:4"] =
            "9f112c90fb81c240bf3d107f7db8afa473c2031a5ea595de64632375209c3d18",
        ["SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalDatabaseFamilyTests/OriginalPostgresDeleteRequiresProjectWideIdAbsence:3"] =
            "a14cb9a8d224b9ffea4ab2b48fc6d883d48f337155388d90d6107beaf8aa98e4",
        ["SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalDatabaseFamilyTests/OriginalProjectConnectionListsRejectValidUnexpectedRows:4"] =
            "853c1f5263ad52acaff848de7a3cc86006eb1830b3f0146c92a5f2af806f337d",
        ["SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalProjectFamilyTests/DuplicateProjectMembershipsCannotCertifyInventory:1"] =
            "222fdfe3a268f2ee2cebaf050323d642da34033b4469989c84fa9797d9d5f589",
        ["SecretKit.AzureKeyVault.Conformance.Tests:/*/*/NativeInfrastructureTests/ExactInventoryRegistersEveryAzureCase:1"] =
            "50ba94a85228c73080273024dcbff2f2b7d272a93c11246c01f5ee5436d0b9dd",
        ["SecretKit.Infisical.Conformance.Tests:/*/*/NativeInfrastructureTests/ExactInventoryRegistersEveryInfisicalCase:1"] =
            "dcb5a14663ce691c3eb2a29ca6d51f35dc8613d6b215d5aa414885b7d2328fc6",
        ["SecretKit.AzureKeyVault.Conformance.Tests:/*/*/AzureManagementOperationNativeCaptureTests/StatusDeniedVaultRecoverThrowingRetentionHookStillJoinsActualTask:2"] =
            "e3cc5ef795bfcbc4047b9ffa554c92516cde1a52382c44f7e81e7606413f4fe9",
        ["SecretKit.AzureKeyVault.Conformance.Tests:/*/*/AzureManagementOperationNativeCaptureTests/StatusDeniedVaultRecoverGenericCaptureCannotGrantQualifiedMembership:1"] =
            "3450f79905ae398ce42f8033c5bb70f91f57df7e0224627e28bc3b47ac4a3896",
        ["SecretKit.AzureKeyVault.Conformance.Tests:/*/*/AzureManagementOperationNativeCaptureTests/StatusDeniedVaultRecoverOwnsOriginalStartAndDeniedTask:2"] =
            "86b79051531d1e666d07c1f6936e8f7beeb458ada18300edb8599d95983b0399",
        ["SecretKit.AzureKeyVault.Conformance.Tests:/*/*/AzureManagementOperationNativeCaptureTests/StatusDeniedVaultRecoverRequiresOriginalQualified201:9"] =
            "21168bc215bc0929075d33881704febbf6d0c419966bae29b5b4caa300a79df3",
        ["SecretKit.AzureKeyVault.Conformance.Tests:/*/*/AzureManagementOperationNativeCaptureTests/StatusDeniedVaultRecoverUnqualifiedPollCannotMintDenial:6"] =
            "f7ec0cef20a8ac7df595797619c935eb5e6883f900f8e641dbd08323f00b3a7c",
        ["SecretKit.AzureKeyVault.Conformance.Tests:/*/*/AzureVaultFixtureProvisionerTests/StatusDeniedVaultRecoverGenericJournalCannotEndOrSettleOriginalDispatch:1"] =
            "04261bf31a08da7830855c9d1f441319167e5fb3ba7dcef8a77f79d00af03a24",
        ["SecretKit.AzureKeyVault.Conformance.Tests:/*/*/AzureVaultFixtureProvisionerTests/StatusDeniedVaultRecoverCorruptHistoryCannotReviveAfterRestoration:9"] =
            "08cb906e159b329f1197979a4cfac798631263703eacc95b0f85f09a52d4df93",
        ["SecretKit.AzureKeyVault.Conformance.Tests:/*/*/AzureVaultFixtureProvisionerTests/StatusDeniedVaultRecoverNeverSelectedDeletedSetupPurgesWithoutRecovering:2"] =
            "33f55936d448ad77d5ba2b655719078d187b057df77fda7a488c8090a4e0a1eb",
        ["SecretKit.AzureKeyVault.Conformance.Tests:/*/*/AzureVaultFixtureProvisionerTests/StatusDeniedVaultRecoverLostCleanupResponseCannotReplayOrBorrowFreshAbsence:2"] =
            "524e5466d6b387697ba7154a3166c6f45d65f435d6cf131f313b1340a615eca0",
        ["SecretKit.AzureKeyVault.Conformance.Tests:/*/*/AzureVaultFixtureProvisionerTests/StatusDeniedVaultRecoverRequiresCompletePreDeleteConfigurationAndOwnedTombstone:24"] =
            "2433e0baf7fae67964ca4ca54155383bad23bcc6eb940727500308ab89ec112e",
        ["SecretKit.AzureKeyVault.Conformance.Tests:/*/*/AzureVaultFixtureProvisionerTests/StatusDeniedVaultRecoverDisposalJoinsActualBorrowers:9"] =
            "e91cb2ed40b49f997fb43b303b57e2a5db259b9b4a501001a6d329d2c38ba997",
        ["SecretKit.AzureKeyVault.Conformance.Tests:/*/*/AzureVaultFixtureProvisionerTests/StatusDeniedVaultRecoverCleanupRequiresFreshFullSelectedConfiguration:5"] =
            "6cc63419c0cc506277136edf437c013b42d2ec04c5f1530c606abb879024bc9b",
        ["SecretKit.AzureKeyVault.Conformance.Tests:/*/*/AzureVaultFixtureProvisionerTests/StatusDeniedVaultRecoverRequiresOriginalExclusionBeforeSetup:7"] =
            "40a020a335d21e5137f7893c562eb15abd51038e086303a4db9844d2a6fc41aa",
        ["SecretKit.AzureKeyVault.Conformance.Tests:/*/*/AzureVaultFixtureProvisionerTests/StatusDeniedVaultRecoverLostContinuityCannotSettle:2"] =
            "832d8169decd2ec3d8a18eb28dce03ed11d0f49aa42d3f12264d31264bccfc7b",
        ["SecretKit.AzureKeyVault.Conformance.Tests:/*/*/AzureVaultFixtureProvisionerTests/StatusDeniedVaultRecoverFinalAbsenceRequiresDurableFlush:1"] =
            "c4acc45002417afeb8138bbd0015ab759eca4956767adf8c9c6925d7020feb85",
        ["SecretKit.AzureKeyVault.Conformance.Tests:/*/*/AzureVaultFixtureProvisionerTests/StatusDeniedVaultRecoverJoinsOriginalTasksAndFullConfiguration:2"] =
            "56920153b0a5de1c3022da17dccc58551b7c3b284e3da357709476af08d74047",
        ["SecretKit.AzureKeyVault.Conformance.Tests:/*/*/AzureVaultFixtureProvisionerTests/StatusDeniedVaultRecoverRequiresIndependentCompletionAndOwnedConfiguration:17"] =
            "1a913296a0bb1c684618eec2c13b8281e94ffc028b4b0419346a3e4cb70e5c46",
        ["SecretKit.AzureKeyVault.Conformance.Tests:/*/*/AzureVaultFixtureProvisionerTests/StatusDeniedVaultRecoverForeignHandleCannotConsumeOriginalCheck:1"] =
            "5d0b57fad46645f2a4279489e9c2f46fb2ce72503f16172071b8506b0efaa917",
        ["SecretKit.AzureKeyVault.Conformance.Tests:/*/*/AzureVaultFixtureProvisionerTests/StatusDeniedVaultRecoverObservationFlushRetryPreservesOriginalCandidate:2"] =
            "db5bb4b5597810fe8491ff16cf887dbcbb2a62d967739f255fee717215ef1c91",
        ["SecretKit.AzureKeyVault.Conformance.Tests:/*/*/AzureVaultFixtureProvisionerTests/StatusDeniedVaultRecoverColdCleanupRequiresDurableSettlement:2"] =
            "0af52349c501035c27ebb5669331c5a7c5cfb141abba85fb0062fea1005a9397",
        ["SecretKit.AzureKeyVault.Conformance.Tests:/*/*/AzureManagementOperationResourceCollectorTests/StatusDeniedVaultRecoverTombstoneCannotDefaultMissingFields:9"] =
            "6ac3dfd620479212fa899f38a0c57cc7d546e15960f43315e6539b586b63898d",
        ["SecretKit.AzureKeyVault.Conformance.Tests:/*/*/AzureManagementOperationResourceCollectorTests/StatusDeniedVaultRecoverTombstoneRequiresExactPreDeleteIdentity:5"] =
            "5d9126a2648f3a153cbbd706feabe730ee3b924e07e13bf2fdc6e07a6857b6fd",
        ["SecretKit.AzureKeyVault.Conformance.Tests:/*/*/AzureManagementOperationResourceCollectorTests/StatusDeniedVaultRecoverAbsenceRequiresNativeErrorAgreement:5"] =
            "3669c0af60cfee7d50a459881fde80fafc4a48993ba950811097a08af9e29c76",
        ["SecretKit.AzureKeyVault.Conformance.Tests:/*/*/AzureManagementOperationResourceCollectorTests/StatusDeniedVaultRecoverGenericReadCannotGrantTypedProof:1"] =
            "ab3ca99846f2ebac2134326cbd480816fc62a105db06cbc04f87410f3a57dbba",
        ["SecretKit.AzureKeyVault.Conformance.Tests:/*/*/AzureManagementOperationResourceCollectorTests/StatusDeniedVaultRecoverLateOriginalCallerCancellationRevokesReadProof:1"] =
            "e3656c29911e5456782f17c6aae6425a317b5fe945b4fd489e7e2ec7bc279bbd",
        ["SecretKit.AzureKeyVault.Conformance.Tests:/*/*/AzureManagementOperationResourceCollectorTests/StatusDeniedVaultRecoverReadOwnsExactPhaseAndNativeTask:12"] =
            "22113821f2fe74fac5e7efe5c3de14f75868b1c7d2e2e0beca288223a39f4103",
        ["SecretKit.AzureKeyVault.Conformance.Tests:/*/*/AzureManagementOperationResourceCollectorTests/StatusDeniedVaultRecoverReadCannotDefaultMissingConfiguration:16"] =
            "fd34a8017afb75686342ad7639bd4618fea6e0d5476477960f3aade2cd5571ea",
        ["SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalProjectFamilyTests/ProjectCleanupRequiresExactAbsenceAndCompleteObserverOmission:4"] =
            "cd70f874ce45e8b81a2671c38ee5fcb845591f64e3aed962dcf238c16664f719",
        ["SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalProjectFamilyTests/OrganizationGroupOwnershipRejectsInvalidProfileBeforeOwnership:41"] =
            "ebca92d3268ad9b6735adaa8230999442b22960b7e55955c9d0968cb39bfa39b",
        ["SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalProjectFamilyTests/OrganizationGroupOwnershipFaultsCannotCertifyEarlyFailure:8"] =
            "21d4490b60e6200a0717773942230c26c43a8c0a5053b7409a21639702fe6a61",
        ["SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalProjectFamilyTests/OrganizationGroupOwnershipTemporalProfileMustBeExplicit:2"] =
            "51cb53f54769832aa3a641af8d088330443d7cde0590fec0c1c2382187f67cd8",
        ["SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalProjectFamilyTests/OrganizationGroupOwnershipNativeOwnerAssignmentCannotBeUnlinked:1"] =
            "27e38df7f6d35b2b3dba5de153d6f5ebd749df102f4e424a8b9edcbbf3b0886c",
        ["SecretKit.Infisical.Conformance.Tests:/*/*/InfisicalProjectFamilyTests/ProjectFixtureRequiresCreatorAuthorityAndExplicitObserverMembership:1"] =
            "35815c21a7e255db615304e78fd470867f6c96716bd44537684a675bb97f0044",
    };
}
