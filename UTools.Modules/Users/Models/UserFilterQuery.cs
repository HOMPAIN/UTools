namespace UTools.Modules.Users;

/// <summary>
/// Filter query for listing Linux users.
/// </summary>
public sealed record UserFilterQuery(
    UserFilterPreset Preset = UserFilterPreset.Regular,
    string? SearchText = null);
