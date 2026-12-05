namespace UTools.CommandRunner.Session;

/// <summary>
/// Describes Linux identity and privilege elevation capabilities for an authenticated user session.
/// </summary>
public sealed record SessionCapabilities
{
    public required string Username { get; init; }

    public int Uid { get; init; }

    public int PrimaryGid { get; init; }

    public bool IsRoot { get; init; }

    public bool CanSudoNoPassword { get; init; }

    public bool CanSudoWithPassword { get; init; }

    public bool CanSudo => IsRoot || CanSudoNoPassword || CanSudoWithPassword;
}
