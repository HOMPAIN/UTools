using MudBlazor.Services;
using UTools.CommandRunner.Abstractions;
using UTools.CommandRunner.Auth;
using UTools.CommandRunner.Execution;
using UTools.CommandRunner.Files;
using UTools.Modules.Packages;
using UTools.Modules.Users;
using UTools.Web.Components;
using UTools.Web.Services;

var builder = WebApplication.CreateBuilder(args);

builder.Services.AddRazorComponents()
    .AddInteractiveServerComponents();

builder.Services.AddMudServices();

// Linux execution layer and domain services are stateless: all per-user state travels in UserExecutionSession.
builder.Services.AddSingleton<ILinuxCommandRunner, LinuxCommandRunner>();
builder.Services.AddSingleton<ILinuxAuthService, LinuxAuthService>();
builder.Services.AddSingleton<ILinuxFileAccessor, LinuxFileAccessor>();
builder.Services.AddSingleton<IUserManagementService, LinuxUserManagementService>();
builder.Services.AddSingleton<IGroupManagementService, LinuxGroupManagementService>();
builder.Services.AddSingleton<IPackageManagementService, LinuxPackageManagementService>();
builder.Services.AddSingleton<IPackageJobCoordinator, PackageJobCoordinator>();

// Scoped in Blazor Server == one instance per circuit. Disposing the circuit zeroes the in-memory password.
builder.Services.AddScoped<WebSessionState>();
builder.Services.AddSingleton<LoginThrottle>();

var app = builder.Build();

if (!app.Environment.IsDevelopment())
{
    app.UseExceptionHandler("/Error", createScopeForErrors: true);
}

app.UseStatusCodePagesWithReExecute("/not-found", createScopeForStatusCodePages: true);
app.UseAntiforgery();

app.MapStaticAssets();
app.MapRazorComponents<App>()
    .AddInteractiveServerRenderMode();

app.Run();
