using UTools.CommandRunner.Session;
using UTools.Modules.Common;

namespace UTools.Modules.Packages;

/// <summary>
/// Provides read queries, dry-run previews, package pinning, APT repository, and unattended-upgrades management.
/// </summary>
public interface IPackageManagementService
{
    Task<ModuleResult<PackageSystemStatusDto>> GetSystemStatusAsync(
        UserExecutionSession session,
        CancellationToken ct = default);

    Task<ModuleResult<IReadOnlyList<UpgradablePackageDto>>> GetUpgradablePackagesAsync(
        UpgradableFilter filter,
        UserExecutionSession session,
        CancellationToken ct = default);

    Task<ModuleResult<IReadOnlyList<PackageSummaryDto>>> QueryPackagesAsync(
        PackageQuery query,
        UserExecutionSession session,
        CancellationToken ct = default);

    Task<ModuleResult<PackageDetailsDto>> GetPackageDetailsAsync(
        string packageName,
        UserExecutionSession session,
        CancellationToken ct = default);

    Task<ModuleResult<IReadOnlyList<PackageFileEntryDto>>> GetPackageFilesAsync(
        string packageName,
        UserExecutionSession session,
        CancellationToken ct = default);

    Task<ModuleResult<PackageOperationPreviewDto>> PreviewOperationAsync(
        PackageOperationPreviewRequest request,
        UserExecutionSession session,
        CancellationToken ct = default);

    Task<ModuleResult<DebPackageInfoDto>> InspectDebFileAsync(
        string debFilePath,
        bool includeInstallPreview,
        UserExecutionSession session,
        CancellationToken ct = default);

    Task<ModuleResult> SetPackageHoldAsync(
        string packageName,
        bool hold,
        UserExecutionSession session,
        CancellationToken ct = default);

    Task<ModuleResult> SetPackageManualAsync(
        string packageName,
        bool manual,
        UserExecutionSession session,
        CancellationToken ct = default);

    Task<ModuleResult<PackageCleanupSummaryDto>> GetCleanupSummaryAsync(
        UserExecutionSession session,
        CancellationToken ct = default);

    Task<ModuleResult<IReadOnlyList<AptRepositoryDto>>> GetRepositoriesAsync(
        UserExecutionSession session,
        CancellationToken ct = default);

    Task<ModuleResult> SetRepositoryEnabledAsync(
        string entryId,
        bool enabled,
        UserExecutionSession session,
        CancellationToken ct = default);

    Task<ModuleResult<AptRepositoryDto>> AddCustomRepositoryAsync(
        AddAptRepositoryRequest request,
        UserExecutionSession session,
        CancellationToken ct = default);

    Task<ModuleResult> RemoveCustomRepositoryAsync(
        string filePath,
        UserExecutionSession session,
        CancellationToken ct = default);

    Task<ModuleResult<AutoUpdateSettingsDto>> GetAutoUpdateSettingsAsync(
        UserExecutionSession session,
        CancellationToken ct = default);

    Task<ModuleResult> UpdateAutoUpdateSettingsAsync(
        UpdateAutoUpdateSettingsRequest request,
        UserExecutionSession session,
        CancellationToken ct = default);

    Task<ModuleResult<IReadOnlyList<AptHistoryEntryDto>>> GetHistoryAsync(
        int maxEntries,
        UserExecutionSession session,
        CancellationToken ct = default);
}
