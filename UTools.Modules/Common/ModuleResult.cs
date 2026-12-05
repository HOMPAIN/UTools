using UTools.CommandRunner.Abstractions;
using UTools.CommandRunner.Models;

namespace UTools.Modules.Common;

/// <summary>
/// Represents the outcome of a module operation without a return payload.
/// </summary>
public sealed record ModuleResult(
    bool Succeeded,
    ModuleErrorCode ErrorCode,
    string? ErrorMessage)
{
    public static ModuleResult Ok() => new(true, ModuleErrorCode.None, null);

    public static ModuleResult Fail(ModuleErrorCode errorCode, string errorMessage)
    {
        if (errorCode == ModuleErrorCode.None)
        {
            throw new ArgumentException("Failure error code cannot be None.", nameof(errorCode));
        }

        ArgumentException.ThrowIfNullOrWhiteSpace(errorMessage);
        return new ModuleResult(false, errorCode, errorMessage);
    }

    public static ModuleResult FromCommandResult(CommandResult result, string fallbackMessage)
    {
        ArgumentNullException.ThrowIfNull(result);
        ArgumentException.ThrowIfNullOrWhiteSpace(fallbackMessage);

        if (result.IsSuccess)
        {
            return Ok();
        }

        ModuleErrorCode code = MapFailureKind(result.FailureKind);
        string message = ExtractDiagnostic(result.StdErr, result.StdOut, fallbackMessage);
        return new ModuleResult(false, code, message);
    }

    public static ModuleResult FromFileWriteResult(FileWriteResult result, string fallbackMessage)
    {
        ArgumentNullException.ThrowIfNull(result);
        ArgumentException.ThrowIfNullOrWhiteSpace(fallbackMessage);

        if (result.Success)
        {
            return Ok();
        }

        ModuleErrorCode code = MapFailureKind(result.FailureKind);
        string message = string.IsNullOrWhiteSpace(result.ErrorMessage) ? fallbackMessage : result.ErrorMessage.Trim();
        return new ModuleResult(false, code, message);
    }

    internal static ModuleErrorCode MapFailureKind(CommandFailureKind failureKind)
    {
        return failureKind switch
        {
            CommandFailureKind.None => ModuleErrorCode.None,
            CommandFailureKind.AuthenticationFailed => ModuleErrorCode.AuthenticationFailed,
            CommandFailureKind.PermissionDenied => ModuleErrorCode.PermissionDenied,
            CommandFailureKind.TimedOut => ModuleErrorCode.TimedOut,
            CommandFailureKind.Cancelled => ModuleErrorCode.Cancelled,
            CommandFailureKind.CommandNotFound => ModuleErrorCode.CommandFailed,
            CommandFailureKind.NonZeroExit => ModuleErrorCode.CommandFailed,
            _ => ModuleErrorCode.CommandFailed
        };
    }

    internal static string ExtractDiagnostic(string? stdErr, string? stdOut, string fallback)
    {
        if (!string.IsNullOrWhiteSpace(stdErr))
        {
            return stdErr.Trim();
        }

        if (!string.IsNullOrWhiteSpace(stdOut))
        {
            return stdOut.Trim();
        }

        return fallback;
    }
}

/// <summary>
/// Represents the outcome of a module operation returning a typed payload.
/// </summary>
public sealed record ModuleResult<T>(
    bool Succeeded,
    T? Value,
    ModuleErrorCode ErrorCode,
    string? ErrorMessage)
{
    public static ModuleResult<T> Ok(T value) => new(true, value, ModuleErrorCode.None, null);

    public static ModuleResult<T> Fail(ModuleErrorCode errorCode, string errorMessage)
    {
        if (errorCode == ModuleErrorCode.None)
        {
            throw new ArgumentException("Failure error code cannot be None.", nameof(errorCode));
        }

        ArgumentException.ThrowIfNullOrWhiteSpace(errorMessage);
        return new ModuleResult<T>(false, default, errorCode, errorMessage);
    }

    public static ModuleResult<T> FromCommandResult(CommandResult result, string fallbackMessage)
    {
        ArgumentNullException.ThrowIfNull(result);
        ArgumentException.ThrowIfNullOrWhiteSpace(fallbackMessage);

        ModuleErrorCode code = ModuleResult.MapFailureKind(result.FailureKind);
        if (code == ModuleErrorCode.None)
        {
            code = ModuleErrorCode.CommandFailed;
        }

        string message = ModuleResult.ExtractDiagnostic(result.StdErr, result.StdOut, fallbackMessage);
        return new ModuleResult<T>(false, default, code, message);
    }

    public static ModuleResult<T> FromFileWriteResult(FileWriteResult result, string fallbackMessage)
    {
        ArgumentNullException.ThrowIfNull(result);
        ArgumentException.ThrowIfNullOrWhiteSpace(fallbackMessage);

        ModuleErrorCode code = ModuleResult.MapFailureKind(result.FailureKind);
        if (code == ModuleErrorCode.None)
        {
            code = ModuleErrorCode.CommandFailed;
        }

        string message = string.IsNullOrWhiteSpace(result.ErrorMessage) ? fallbackMessage : result.ErrorMessage.Trim();
        return new ModuleResult<T>(false, default, code, message);
    }

    public static ModuleResult<T> FromFailure(ModuleResult failedResult)
    {
        ArgumentNullException.ThrowIfNull(failedResult);
        if (failedResult.Succeeded)
        {
            throw new ArgumentException("Cannot convert a succeeded result into a failure result.", nameof(failedResult));
        }

        return new ModuleResult<T>(false, default, failedResult.ErrorCode, failedResult.ErrorMessage);
    }
}
