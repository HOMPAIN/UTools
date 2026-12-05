namespace UTools.Modules.Common;

/// <summary>
/// Represents standardized domain and execution error codes returned by UTools modules.
/// </summary>
public enum ModuleErrorCode
{
    None,
    ValidationError,
    NotFound,
    AlreadyExists,
    PermissionDenied,
    AuthenticationFailed,
    SelfLockoutPrevented,
    ProtectedResource,
    DependencyConflict,
    CommandFailed,
    TimedOut,
    Cancelled
}
