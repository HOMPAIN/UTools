using System.Security.Cryptography.X509Certificates;
using Microsoft.AspNetCore.Components.Server.Circuits;
using Microsoft.Net.Http.Headers;
using MudBlazor.Services;
using UTools.CommandRunner.Abstractions;
using UTools.CommandRunner.Auth;
using UTools.CommandRunner.Execution;
using UTools.CommandRunner.Files;
using UTools.CommandRunner.Session;
using UTools.Modules.Backups;
using UTools.Modules.Common;
using UTools.Modules.Disks;
using UTools.Modules.Firewall;
using UTools.Modules.Logs;
using UTools.Modules.Network;
using UTools.Modules.Packages;
using UTools.Modules.Services;
using UTools.Modules.Shares;
using UTools.Modules.SystemInfo;
using UTools.Modules.SystemSettings;
using UTools.Modules.Users;
using UTools.Web.Components;
using UTools.Web.Services;

UToolsHostBootstrap.TryDisableTransparentHugePages();
if (args.Length > 0 && args[0].Equals("--cli", StringComparison.OrdinalIgnoreCase))
{
    return await UTools.Cli.UToolsCliHost.RunAsync(args[1..]).ConfigureAwait(false);
}

ThreadPool.SetMinThreads(2, 2);

UToolsStartupConfig startupConfig = UToolsHostBootstrap.ResolveStartupConfig(args);
X509Certificate2? selfSignedCert = null;

var builder = WebApplication.CreateBuilder(args);

if (startupConfig.UseHttps)
{
    selfSignedCert = UToolsHostBootstrap.LoadOrCreateSelfSignedCertificate(startupConfig.BindAddress);
}

builder.WebHost.ConfigureKestrel(kestrel =>
{
    kestrel.Limits.MaxConcurrentConnections = 32;
    kestrel.Limits.MaxConcurrentUpgradedConnections = 16;
    if (selfSignedCert is not null)
    {
        kestrel.ConfigureHttpsDefaults(https =>
        {
            https.ServerCertificate = selfSignedCert;
        });
    }
});

builder.WebHost.UseUrls(startupConfig.Url);

builder.Services.AddRazorComponents()
    .AddInteractiveServerComponents(options =>
    {
        options.DisconnectedCircuitMaxRetained = 5;
        options.DisconnectedCircuitRetentionPeriod = TimeSpan.FromSeconds(30);
        options.MaxBufferedUnacknowledgedRenderBatches = 5;
    });

builder.Services.AddMudServices();

// Linux execution layer and domain services are stateless: all per-user state travels in UserExecutionSession.
builder.Services.AddSingleton(startupConfig);
builder.Services.AddSingleton<ILinuxCommandRunner, LinuxCommandRunner>();
builder.Services.AddSingleton<ILinuxAuthService, LinuxAuthService>();
builder.Services.AddSingleton<ILinuxFileAccessor, LinuxFileAccessor>();
builder.Services.AddSingleton<IUserManagementService, LinuxUserManagementService>();
builder.Services.AddSingleton<IGroupManagementService, LinuxGroupManagementService>();
builder.Services.AddSingleton<IPackageManagementService, LinuxPackageManagementService>();
builder.Services.AddSingleton<IPackageJobCoordinator, PackageJobCoordinator>();
builder.Services.AddSingleton<INetworkManagementService, LinuxNetworkManagementService>();
builder.Services.AddSingleton<INetworkChangeCoordinator, NetworkChangeCoordinator>();
builder.Services.AddSingleton<INetworkDiagnosticService, LinuxNetworkDiagnosticService>();
builder.Services.AddSingleton<IDiskManagementService, LinuxDiskManagementService>();
builder.Services.AddSingleton<IDiskJobCoordinator, DiskJobCoordinator>();
builder.Services.AddSingleton<IFirewallManagementService, LinuxFirewallManagementService>();
builder.Services.AddSingleton<IFirewallChangeCoordinator, FirewallChangeCoordinator>();
builder.Services.AddSingleton<IBackupManagementService, LinuxBackupManagementService>();
builder.Services.AddSingleton<IBackupJobCoordinator, BackupJobCoordinator>();
builder.Services.AddSingleton<IShareManagementService, LinuxShareManagementService>();
builder.Services.AddSingleton<IServiceManagementService, LinuxServiceManagementService>();
builder.Services.AddSingleton<ILogManagementService, LinuxLogManagementService>();
builder.Services.AddSingleton<ISystemInfoService, LinuxSystemInfoService>();
builder.Services.AddSingleton<LinuxSystemSettingsService>();
builder.Services.AddSingleton<ISystemSettingsService>(sp => sp.GetRequiredService<LinuxSystemSettingsService>());
builder.Services.AddSingleton<ISystemBackgroundActivityTracker>(sp => sp.GetRequiredService<LinuxSystemSettingsService>());

// Scoped in Blazor Server == one instance per circuit. Disposing the circuit zeroes the in-memory password.
builder.Services.AddScoped<WebSessionState>();
builder.Services.AddScoped<CircuitHandler, UToolsCircuitHandler>();
builder.Services.AddSingleton<LoginThrottle>();
builder.Services.AddSingleton<BackupDownloadTicketService>();
builder.Services.AddSingleton<LogDownloadTicketService>();
builder.Services.AddSingleton<UToolsLifecycleMonitor>();
builder.Services.AddHostedService(sp => sp.GetRequiredService<UToolsLifecycleMonitor>());
builder.Services.AddSingleton<UiLanguageService>();

var app = builder.Build();
// Initialize UiLang.Current from persisted preferences before handling the first request.
_ = app.Services.GetRequiredService<UiLanguageService>();
if (selfSignedCert is not null)
{
    app.Lifetime.ApplicationStopped.Register(() => selfSignedCert.Dispose());
}

if (!app.Environment.IsDevelopment())
{
    app.UseExceptionHandler("/Error", createScopeForErrors: true);
}

app.UseStatusCodePagesWithReExecute("/not-found", createScopeForStatusCodePages: true);
app.UseAntiforgery();

app.MapStaticAssets();
app.MapRazorComponents<App>()
    .AddInteractiveServerRenderMode();

app.MapGet("/api/backups/download/{token}", async (
    string token,
    BackupDownloadTicketService ticketService,
    IBackupManagementService backupService,
    HttpContext context) =>
{
    (UserExecutionSession ClonedSession, string BackupId)? ticket = ticketService.ConsumeTicket(token);
    if (ticket is null)
    {
        return Results.NotFound();
    }

    (UserExecutionSession clonedSession, string backupId) = ticket.Value;
    using IDisposable downloadScope = ticketService.BeginDownloadScope();
    try
    {
        ModuleResult<BackupDownloadMetadataDto> metaRes = await backupService
            .GetDownloadMetadataAsync(backupId, clonedSession, context.RequestAborted);
        if (!metaRes.Succeeded)
        {
            string err = metaRes.ErrorMessage ?? UiLang.T("Failed to prepare backup download.", "Не удалось подготовить скачивание резервной копии.");
            return metaRes.ErrorCode switch
            {
                ModuleErrorCode.NotFound => Results.Text(err, "text/plain; charset=utf-8", statusCode: StatusCodes.Status404NotFound),
                ModuleErrorCode.PermissionDenied or ModuleErrorCode.AuthenticationFailed =>
                    Results.Text(err, "text/plain; charset=utf-8", statusCode: StatusCodes.Status403Forbidden),
                _ => Results.Text(err, "text/plain; charset=utf-8", statusCode: StatusCodes.Status500InternalServerError)
            };
        }

        BackupDownloadMetadataDto meta = metaRes.Value!;
        context.Response.ContentType = "application/octet-stream";

        var contentDisposition = new ContentDispositionHeaderValue("attachment");
        contentDisposition.SetHttpFileName(meta.FileName);
        context.Response.Headers.ContentDisposition = contentDisposition.ToString();

        if (meta.ContentLength is { } contentLength && contentLength >= 0)
        {
            context.Response.ContentLength = contentLength;
        }

        ModuleResult streamRes = await backupService
            .StreamBackupDownloadAsync(backupId, context.Response.Body, clonedSession, context.RequestAborted);
        if (!streamRes.Succeeded && !context.Response.HasStarted)
        {
            context.Response.StatusCode = StatusCodes.Status500InternalServerError;
            context.Response.ContentType = "text/plain; charset=utf-8";
            await context.Response.WriteAsync(
                streamRes.ErrorMessage ?? UiLang.T("Error streaming backup download.", "Ошибка потоковой передачи резервной копии."),
                context.RequestAborted);
        }

        return Results.Empty;
    }
    finally
    {
        clonedSession.Dispose();
    }
});

app.MapGet("/api/logs/download/{token}", async (
    string token,
    LogDownloadTicketService ticketService,
    ILogManagementService logService,
    HttpContext context) =>
{
    (UserExecutionSession ClonedSession, LogArchiveExportRequest Request)? ticket = ticketService.ConsumeTicket(token);
    if (ticket is null)
    {
        return Results.NotFound();
    }

    (UserExecutionSession clonedSession, LogArchiveExportRequest exportRequest) = ticket.Value;
    using IDisposable downloadScope = ticketService.BeginDownloadScope();
    try
    {
        string tempZipPath = Path.Combine(Path.GetTempPath(), $"utools-logs-{Guid.NewGuid():N}.zip");
        await using var zipFile = new FileStream(
            tempZipPath,
            FileMode.CreateNew,
            FileAccess.ReadWrite,
            FileShare.None,
            bufferSize: 65536,
            FileOptions.Asynchronous | FileOptions.DeleteOnClose);
        ModuleResult<LogArchiveMetaDto> exportRes = await logService
            .BuildExportArchiveAsync(exportRequest, zipFile, clonedSession, context.RequestAborted);
        if (!exportRes.Succeeded || exportRes.Value is null)
        {
            string err = exportRes.ErrorMessage ?? UiLang.T("Failed to build log archive.", "Не удалось сформировать архив логов.");
            return exportRes.ErrorCode switch
            {
                ModuleErrorCode.ValidationError => Results.Text(err, "text/plain; charset=utf-8", statusCode: StatusCodes.Status400BadRequest),
                ModuleErrorCode.PermissionDenied or ModuleErrorCode.AuthenticationFailed =>
                    Results.Text(err, "text/plain; charset=utf-8", statusCode: StatusCodes.Status403Forbidden),
                _ => Results.Text(err, "text/plain; charset=utf-8", statusCode: StatusCodes.Status500InternalServerError)
            };
        }

        LogArchiveMetaDto meta = exportRes.Value;
        context.Response.ContentType = "application/zip";

        var contentDisposition = new ContentDispositionHeaderValue("attachment");
        contentDisposition.SetHttpFileName(meta.FileName);
        context.Response.Headers.ContentDisposition = contentDisposition.ToString();
        context.Response.ContentLength = zipFile.Length;

        zipFile.Position = 0;
        await zipFile.CopyToAsync(context.Response.Body, context.RequestAborted);
        return Results.Empty;
    }
    finally
    {
        clonedSession.Dispose();
    }
});

app.Run();
return 0;
