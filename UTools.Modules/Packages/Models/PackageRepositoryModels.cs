namespace UTools.Modules.Packages;

/// <summary>
/// APT repository source file format.
/// </summary>
public enum AptRepositoryFormat
{
    OneLineList,
    Deb822Sources
}

/// <summary>
/// Represents an individual APT repository entry from sources.list or sources.list.d.
/// </summary>
public sealed record AptRepositoryDto(
    string EntryId,
    string FilePath,
    AptRepositoryFormat Format,
    bool Enabled,
    string Types,
    string Uris,
    string Suites,
    string Components,
    string? Comment,
    bool IsCustomUtoolsFile);

/// <summary>
/// Request to create a custom APT repository file (/etc/apt/sources.list.d/utools-&lt;slug&gt;.list).
/// </summary>
public sealed record AddAptRepositoryRequest(
    string NameSlug,
    string Uri,
    string Suite,
    string Components,
    bool IncludeSourcePackages = false);
