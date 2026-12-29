using System.Globalization;
using System.Text;
using System.Text.RegularExpressions;

namespace UTools.Modules.Packages.Internal;

internal sealed record DpkgPackageRecord(
    string Name,
    string Version,
    string? Architecture,
    long InstalledSizeKb,
    PackageInstallState InstallState,
    bool IsHeldFromDpkg,
    string? Summary,
    string? Section = null,
    string? Priority = null,
    string? Maintainer = null,
    string? Homepage = null);

internal sealed record AptListUpgradableRecord(
    string Name,
    string Suites,
    string CandidateVersion,
    string? Architecture,
    string InstalledVersion);

internal sealed record AptPolicyRecord(
    string PackageName,
    string? InstalledVersion,
    string? CandidateVersion,
    string? OriginRepository,
    bool IsSecurityOrigin,
    bool IsPhased,
    string PolicyText);

internal enum AptStatusKind
{
    Download,
    PackageManager,
    Error,
    ConfFile,
    Other
}

internal sealed record AptStatusProgress(
    AptStatusKind Kind,
    string Target,
    double? Percent,
    string Message);

internal static partial class AptParsers
{
    [GeneratedRegex(@"\A(?<installed>\d+)\s+upgraded,\s+(?<new>\d+)\s+newly installed,\s+(?<remove>\d+)\s+to remove\s+and\s+(?<kept>\d+)\s+not upgraded\.?\z", RegexOptions.CultureInvariant)]
    private static partial Regex AptSummaryLineRegex();

    [GeneratedRegex(@"(?<num>[0-9][0-9,]*(\.[0-9]+)?)\s*(?<unit>KiB|MiB|GiB|TiB|kB|MB|GB|TB|B)\b", RegexOptions.CultureInvariant)]
    private static partial Regex ByteSizeRegex();

    [GeneratedRegex(@"\A(?<pkg>[^\s/]+)/(?<suites>\S+)\s+(?<cand>\S+)\s+(?<arch>\S+)\s+\[upgradable from:\s+(?<inst>[^\]]+)\]\s*\z", RegexOptions.CultureInvariant)]
    private static partial Regex AptListUpgradableRegex();

    private static readonly string[] KernelAndSystemPrefixes =
    [
        "linux-image-",
        "linux-headers-",
        "linux-modules-",
        "linux-firmware",
        "libc",
        "systemd",
        "udev",
        "libudev",
        "initramfs",
        "armbian",
        "u-boot"
    ];

    public static PackageInstallState ParseDpkgStatusAbbrev(string? statusAbbrev, out bool isHeld)
    {
        isHeld = false;
        if (string.IsNullOrEmpty(statusAbbrev) || statusAbbrev.Length < 2)
        {
            return PackageInstallState.NotInstalled;
        }

        isHeld = statusAbbrev[0] == 'h';
        char stateChar = statusAbbrev[1];
        char errorChar = statusAbbrev.Length >= 3 ? statusAbbrev[2] : ' ';

        if (errorChar == 'R')
        {
            return PackageInstallState.HalfConfigured;
        }

        return stateChar switch
        {
            'i' => PackageInstallState.Installed,
            'c' => PackageInstallState.ResidualConfig,
            'n' => PackageInstallState.NotInstalled,
            'H' or 'U' or 'F' or 'W' or 't' => PackageInstallState.HalfConfigured,
            _ => PackageInstallState.HalfConfigured
        };
    }

    public static IReadOnlyList<DpkgPackageRecord> ParseDpkgQueryLines(string? output, bool detailedFormat = false)
    {
        if (string.IsNullOrWhiteSpace(output))
        {
            return Array.Empty<DpkgPackageRecord>();
        }

        int expectedMaxCols = detailedFormat ? 10 : 6;
        var result = new List<DpkgPackageRecord>();
        foreach (string rawLine in SplitLines(output))
        {
            if (string.IsNullOrWhiteSpace(rawLine))
            {
                continue;
            }

            string[] parts = rawLine.Split('\t', expectedMaxCols);
            if (parts.Length < 5)
            {
                continue;
            }

            string name = parts[0].Trim();
            if (string.IsNullOrEmpty(name))
            {
                continue;
            }

            string version = parts[1].Trim();
            string? arch = NullIfEmpty(parts[2].Trim());
            long.TryParse(parts[3].Trim(), NumberStyles.Integer, CultureInfo.InvariantCulture, out long sizeKb);
            PackageInstallState installState = ParseDpkgStatusAbbrev(parts[4], out bool isHeld);

            if (detailedFormat && parts.Length >= 10)
            {
                string? section = NullIfEmpty(parts[5].Trim());
                string? priority = NullIfEmpty(parts[6].Trim());
                string? maintainer = NullIfEmpty(parts[7].Trim());
                string? homepage = NullIfEmpty(parts[8].Trim());
                string? summary = NullIfEmpty(parts[9].Trim());

                result.Add(new DpkgPackageRecord(
                    name,
                    version,
                    arch,
                    sizeKb,
                    installState,
                    isHeld,
                    summary,
                    section,
                    priority,
                    maintainer,
                    homepage));
            }
            else
            {
                string? summary = parts.Length >= 6 ? NullIfEmpty(parts[5].Trim()) : null;
                result.Add(new DpkgPackageRecord(
                    name,
                    version,
                    arch,
                    sizeKb,
                    installState,
                    isHeld,
                    summary));
            }
        }

        return result;
    }

    public static HashSet<string> ParseNameSet(string? output)
    {
        var set = new HashSet<string>(StringComparer.Ordinal);
        if (string.IsNullOrWhiteSpace(output))
        {
            return set;
        }

        foreach (string rawLine in SplitLines(output))
        {
            string trimmed = rawLine.Trim();
            if (string.IsNullOrEmpty(trimmed) || trimmed.StartsWith('#'))
            {
                continue;
            }

            set.Add(trimmed);
        }

        return set;
    }

    public static IReadOnlyList<string> ParseNameList(string? output)
    {
        if (string.IsNullOrWhiteSpace(output))
        {
            return Array.Empty<string>();
        }

        var list = new List<string>();
        var seen = new HashSet<string>(StringComparer.Ordinal);
        foreach (string rawLine in SplitLines(output))
        {
            string trimmed = rawLine.Trim();
            if (string.IsNullOrEmpty(trimmed) || trimmed.StartsWith('#'))
            {
                continue;
            }

            if (seen.Add(trimmed))
            {
                list.Add(trimmed);
            }
        }

        return list;
    }

    public static bool ContainsPackage(IReadOnlySet<string> set, string packageName, string? architecture)
    {
        if (set.Contains(packageName))
        {
            return true;
        }

        if (!string.IsNullOrWhiteSpace(architecture) && set.Contains($"{packageName}:{architecture}"))
        {
            return true;
        }

        int colonIdx = packageName.IndexOf(':');
        if (colonIdx > 0 && set.Contains(packageName[..colonIdx]))
        {
            return true;
        }

        return false;
    }

    public static IReadOnlyList<AptListUpgradableRecord> ParseAptListUpgradable(string? output)
    {
        if (string.IsNullOrWhiteSpace(output))
        {
            return Array.Empty<AptListUpgradableRecord>();
        }

        var list = new List<AptListUpgradableRecord>();
        foreach (string rawLine in SplitLines(output))
        {
            string line = rawLine.Trim();
            if (string.IsNullOrEmpty(line) ||
                line.StartsWith("Listing...", StringComparison.OrdinalIgnoreCase) ||
                line.StartsWith("WARNING:", StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }

            Match match = AptListUpgradableRegex().Match(line);
            if (!match.Success)
            {
                continue;
            }

            string pkg = match.Groups["pkg"].Value;
            string suites = match.Groups["suites"].Value;
            string cand = match.Groups["cand"].Value;
            string arch = match.Groups["arch"].Value;
            string inst = match.Groups["inst"].Value.Trim();

            list.Add(new AptListUpgradableRecord(pkg, suites, cand, NullIfEmpty(arch), inst));
        }

        return list;
    }

    public static Dictionary<string, AptPolicyRecord> ParseAptCachePolicy(string? output)
    {
        var map = new Dictionary<string, AptPolicyRecord>(StringComparer.Ordinal);
        if (string.IsNullOrWhiteSpace(output))
        {
            return map;
        }

        string[] lines = SplitLines(output);
        string? currentPkg = null;
        var blockLines = new List<string>();

        void FlushBlock()
        {
            if (currentPkg is null || blockLines.Count == 0)
            {
                return;
            }

            AptPolicyRecord record = ParseSinglePolicyBlock(currentPkg, blockLines);
            map[currentPkg] = record;
        }

        foreach (string rawLine in lines)
        {
            if (rawLine.Length > 0 && !char.IsWhiteSpace(rawLine[0]) && rawLine.TrimEnd().EndsWith(':'))
            {
                FlushBlock();
                blockLines.Clear();
                currentPkg = rawLine.TrimEnd()[..^1];
                blockLines.Add(rawLine);
            }
            else if (currentPkg is not null)
            {
                blockLines.Add(rawLine);
            }
        }

        FlushBlock();
        return map;
    }

    private static AptPolicyRecord ParseSinglePolicyBlock(string packageName, List<string> lines)
    {
        string? installed = null;
        string? candidate = null;
        bool inVersionTable = false;
        bool inCandidateVersion = false;
        bool isPhased = false;
        bool isSecurity = false;
        string? origin = null;

        for (int i = 1; i < lines.Count; i++)
        {
            string raw = lines[i];
            string trimmed = raw.Trim();
            if (string.IsNullOrEmpty(trimmed))
            {
                continue;
            }

            if (!inVersionTable)
            {
                if (trimmed.StartsWith("Installed:", StringComparison.OrdinalIgnoreCase))
                {
                    string val = trimmed["Installed:".Length..].Trim();
                    installed = string.Equals(val, "(none)", StringComparison.OrdinalIgnoreCase) ? null : val;
                    continue;
                }

                if (trimmed.StartsWith("Candidate:", StringComparison.OrdinalIgnoreCase))
                {
                    string val = trimmed["Candidate:".Length..].Trim();
                    candidate = string.Equals(val, "(none)", StringComparison.OrdinalIgnoreCase) ? null : val;
                    continue;
                }

                if (trimmed.StartsWith("Version table:", StringComparison.OrdinalIgnoreCase))
                {
                    inVersionTable = true;
                    continue;
                }
            }
            else
            {
                // Source lines inside a version entry have larger indentation (>= 8 spaces) than version lines.
                int leadingSpaces = CountLeadingSpaces(raw);
                bool isInstalledMarker = trimmed.StartsWith("***", StringComparison.Ordinal);

                if (isInstalledMarker || leadingSpaces <= 7)
                {
                    string versionHeader = isInstalledMarker ? trimmed[3..].TrimStart() : trimmed;
                    string? lineVer = FirstToken(versionHeader);
                    inCandidateVersion = candidate is not null && string.Equals(lineVer, candidate, StringComparison.Ordinal);
                    if (inCandidateVersion && versionHeader.Contains("(phased ", StringComparison.OrdinalIgnoreCase))
                    {
                        isPhased = true;
                    }
                }
                else if (inCandidateVersion)
                {
                    // e.g. "500 http://ports.ubuntu.com/ubuntu-ports resolute-security/main arm64 Packages"
                    string[] tokens = trimmed.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries);
                    if (tokens.Length >= 2)
                    {
                        string sourceTarget = tokens[1];
                        if (!string.Equals(sourceTarget, "/var/lib/dpkg/status", StringComparison.Ordinal))
                        {
                            string candidateOrigin = tokens.Length >= 3 ? $"{sourceTarget} {tokens[2]}" : sourceTarget;
                            origin ??= candidateOrigin;
                            if (IsSecurityOriginText(trimmed))
                            {
                                isSecurity = true;
                                origin = candidateOrigin;
                            }
                        }
                    }
                }
            }
        }

        string policyText = string.Join('\n', lines).TrimEnd();
        return new AptPolicyRecord(packageName, installed, candidate, origin, isSecurity, isPhased, policyText);
    }

    public static bool IsSecurityOriginText(string? text)
    {
        if (string.IsNullOrWhiteSpace(text))
        {
            return false;
        }

        return text.Contains("-security", StringComparison.OrdinalIgnoreCase) ||
               text.Contains("/security.", StringComparison.OrdinalIgnoreCase) ||
               text.Contains("Debian-Security", StringComparison.OrdinalIgnoreCase);
    }

    public static bool IsKernelOrSystemPackage(string? packageName)
    {
        if (string.IsNullOrWhiteSpace(packageName))
        {
            return false;
        }

        foreach (string prefix in KernelAndSystemPrefixes)
        {
            if (packageName.StartsWith(prefix, StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        return false;
    }

    public static IReadOnlyList<(string Name, string Summary)> ParseAptCacheSearch(string? output)
    {
        if (string.IsNullOrWhiteSpace(output))
        {
            return Array.Empty<(string, string)>();
        }

        var list = new List<(string, string)>();
        foreach (string rawLine in SplitLines(output))
        {
            int sepIdx = rawLine.IndexOf(" - ", StringComparison.Ordinal);
            if (sepIdx <= 0)
            {
                continue;
            }

            string name = rawLine[..sepIdx].Trim();
            string summary = rawLine[(sepIdx + 3)..].Trim();
            if (!string.IsNullOrEmpty(name))
            {
                list.Add((name, summary));
            }
        }

        return list;
    }

    public static IReadOnlyList<Dictionary<string, string>> ParseDebianControlStanzas(string? output)
    {
        if (string.IsNullOrWhiteSpace(output))
        {
            return Array.Empty<Dictionary<string, string>>();
        }

        var stanzas = new List<Dictionary<string, string>>();
        Dictionary<string, string>? current = null;
        string? lastKey = null;

        foreach (string rawLine in SplitLines(output))
        {
            if (string.IsNullOrWhiteSpace(rawLine))
            {
                if (current is not null && current.Count > 0)
                {
                    stanzas.Add(current);
                    current = null;
                    lastKey = null;
                }

                continue;
            }

            if (rawLine[0] is ' ' or '\t')
            {
                if (current is not null && lastKey is not null)
                {
                    string cont = rawLine.Trim();
                    string lineValue = cont == "." ? string.Empty : (rawLine.Length > 1 ? rawLine[1..] : string.Empty);
                    current[lastKey] = current[lastKey] + "\n" + lineValue;
                }

                continue;
            }

            int colonIdx = rawLine.IndexOf(':');
            if (colonIdx <= 0)
            {
                continue;
            }

            current ??= new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            string key = rawLine[..colonIdx].Trim();
            string val = rawLine[(colonIdx + 1)..].TrimStart();
            current[key] = val;
            lastKey = key;
        }

        if (current is not null && current.Count > 0)
        {
            stanzas.Add(current);
        }

        return stanzas;
    }

    public static (string? Summary, string? Description) SplitDebianDescription(string? rawDescription)
    {
        if (string.IsNullOrWhiteSpace(rawDescription))
        {
            return (null, null);
        }

        string[] lines = SplitLines(rawDescription);
        string? summary = NullIfEmpty(lines[0].Trim());
        if (lines.Length == 1)
        {
            return (summary, summary);
        }

        string body = string.Join('\n', lines.Skip(1)).Trim();
        return (summary, string.IsNullOrEmpty(body) ? summary : $"{summary}\n{body}");
    }

    public static IReadOnlyList<string> ParseDependsList(string? dependsHeader)
    {
        if (string.IsNullOrWhiteSpace(dependsHeader))
        {
            return Array.Empty<string>();
        }

        return dependsHeader
            .Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
            .ToArray();
    }

    public static DebPackageInfoDto? ParseDebPackageInfo(
        string filePath,
        string? dpkgDebFieldsOutput,
        PackageOperationPreviewDto? installPreview = null)
    {
        IReadOnlyList<Dictionary<string, string>> stanzas = ParseDebianControlStanzas(dpkgDebFieldsOutput);
        if (stanzas.Count == 0)
        {
            return null;
        }

        Dictionary<string, string> fields = stanzas[0];
        if (!fields.TryGetValue("Package", out string? pkgName) || string.IsNullOrWhiteSpace(pkgName))
        {
            return null;
        }

        fields.TryGetValue("Version", out string? version);
        fields.TryGetValue("Architecture", out string? arch);
        fields.TryGetValue("Maintainer", out string? maintainer);
        fields.TryGetValue("Depends", out string? depends);
        fields.TryGetValue("Description", out string? rawDescription);
        (_, string? description) = SplitDebianDescription(rawDescription);

        long? sizeKb = null;
        if (fields.TryGetValue("Installed-Size", out string? sizeStr) &&
            long.TryParse(sizeStr.Trim(), NumberStyles.Integer, CultureInfo.InvariantCulture, out long parsedSize))
        {
            sizeKb = parsedSize;
        }

        return new DebPackageInfoDto(
            filePath,
            pkgName.Trim(),
            NullIfEmpty(version?.Trim()),
            NullIfEmpty(arch?.Trim()),
            NullIfEmpty(maintainer?.Trim()),
            NullIfEmpty(description),
            NullIfEmpty(depends?.Trim()),
            sizeKb,
            installPreview);
    }

    public static PackageFileCategory ClassifyPackageFile(string path)
    {
        if (path.StartsWith("/lib/systemd/system/", StringComparison.Ordinal) ||
            path.StartsWith("/usr/lib/systemd/system/", StringComparison.Ordinal) ||
            path.StartsWith("/etc/systemd/system/", StringComparison.Ordinal))
        {
            return PackageFileCategory.SystemdUnit;
        }

        if (path.StartsWith("/etc/", StringComparison.Ordinal))
        {
            return PackageFileCategory.Config;
        }

        if (path.StartsWith("/bin/", StringComparison.Ordinal) ||
            path.StartsWith("/sbin/", StringComparison.Ordinal) ||
            path.StartsWith("/usr/bin/", StringComparison.Ordinal) ||
            path.StartsWith("/usr/sbin/", StringComparison.Ordinal) ||
            path.StartsWith("/usr/local/bin/", StringComparison.Ordinal) ||
            path.StartsWith("/usr/local/sbin/", StringComparison.Ordinal))
        {
            return PackageFileCategory.Executable;
        }

        return PackageFileCategory.Other;
    }

    public static IReadOnlyList<PackageFileEntryDto> ParseDpkgListFiles(string? output)
    {
        if (string.IsNullOrWhiteSpace(output))
        {
            return Array.Empty<PackageFileEntryDto>();
        }

        var entries = new List<PackageFileEntryDto>();
        foreach (string rawLine in SplitLines(output))
        {
            string line = rawLine.Trim();
            if (string.IsNullOrEmpty(line) || line is "/." or ".")
            {
                continue;
            }

            entries.Add(new PackageFileEntryDto(line, ClassifyPackageFile(line)));
        }

        return entries;
    }

    public static PackageOperationPreviewDto ParseSimulationOutput(string? output, bool succeeded)
    {
        string raw = output?.TrimEnd() ?? string.Empty;
        if (string.IsNullOrWhiteSpace(raw))
        {
            return new PackageOperationPreviewDto(
                succeeded,
                Array.Empty<string>(),
                Array.Empty<string>(),
                Array.Empty<string>(),
                Array.Empty<string>(),
                Array.Empty<string>(),
                null,
                null,
                string.Empty,
                raw);
        }

        var toInstall = new List<string>();
        var toInstallSeen = new HashSet<string>(StringComparer.Ordinal);
        var toUpgrade = new List<string>();
        var toUpgradeSeen = new HashSet<string>(StringComparer.Ordinal);
        var toRemove = new List<string>();
        var toRemoveSeen = new HashSet<string>(StringComparer.Ordinal);
        var toPurge = new List<string>();
        var toPurgeSeen = new HashSet<string>(StringComparer.Ordinal);
        var keptBack = new List<string>();
        var keptBackSeen = new HashSet<string>(StringComparer.Ordinal);

        var sectionNew = new List<string>();
        var sectionUpgrade = new List<string>();
        var sectionRemove = new List<string>();

        string? summaryLine = null;
        long? downloadBytes = null;
        long? diskDeltaBytes = null;
        string? currentSection = null;

        foreach (string rawLine in SplitLines(raw))
        {
            string trimmed = rawLine.Trim();
            if (string.IsNullOrEmpty(trimmed))
            {
                currentSection = null;
                continue;
            }

            if (rawLine.Length > 0 && char.IsWhiteSpace(rawLine[0]) && currentSection is not null)
            {
                foreach (string token in trimmed.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries))
                {
                    switch (currentSection)
                    {
                        case "kept":
                            AddUnique(keptBack, keptBackSeen, token);
                            break;
                        case "new":
                            sectionNew.Add(token);
                            break;
                        case "upgrade":
                            sectionUpgrade.Add(token);
                            break;
                        case "remove":
                            sectionRemove.Add(token);
                            break;
                    }
                }

                continue;
            }

            currentSection = null;

            if (trimmed.StartsWith("The following packages have been kept back:", StringComparison.OrdinalIgnoreCase) ||
                trimmed.StartsWith("The following upgrades have been deferred due to phasing:", StringComparison.OrdinalIgnoreCase) ||
                trimmed.StartsWith("Not upgrading:", StringComparison.OrdinalIgnoreCase))
            {
                currentSection = "kept";
                continue;
            }

            if (trimmed.StartsWith("The following NEW packages will be installed:", StringComparison.OrdinalIgnoreCase) ||
                trimmed.StartsWith("Installing:", StringComparison.OrdinalIgnoreCase) ||
                trimmed.StartsWith("Installing dependencies:", StringComparison.OrdinalIgnoreCase))
            {
                currentSection = "new";
                continue;
            }

            if (trimmed.StartsWith("The following packages will be upgraded:", StringComparison.OrdinalIgnoreCase) ||
                trimmed.StartsWith("Upgrading:", StringComparison.OrdinalIgnoreCase))
            {
                currentSection = "upgrade";
                continue;
            }

            if (trimmed.StartsWith("The following packages will be REMOVED:", StringComparison.OrdinalIgnoreCase) ||
                trimmed.StartsWith("REMOVING:", StringComparison.OrdinalIgnoreCase))
            {
                currentSection = "remove";
                continue;
            }

            if (trimmed.StartsWith("Inst ", StringComparison.Ordinal))
            {
                ParseInstLine(trimmed, toInstall, toInstallSeen, toUpgrade, toUpgradeSeen);
                continue;
            }

            if (trimmed.StartsWith("Remv ", StringComparison.Ordinal))
            {
                string? pkg = ExtractSecondToken(trimmed);
                if (pkg is not null)
                {
                    AddUnique(toRemove, toRemoveSeen, pkg);
                }

                continue;
            }

            if (trimmed.StartsWith("Purg ", StringComparison.Ordinal))
            {
                string? pkg = ExtractSecondToken(trimmed);
                if (pkg is not null)
                {
                    AddUnique(toPurge, toPurgeSeen, pkg);
                }

                continue;
            }

            if (AptSummaryLineRegex().IsMatch(trimmed))
            {
                summaryLine = trimmed;
                continue;
            }

            if (trimmed.StartsWith("Need to get ", StringComparison.OrdinalIgnoreCase))
            {
                string rest = trimmed["Need to get ".Length..];
                int slashIdx = rest.IndexOf('/');
                string downloadPart = slashIdx >= 0 ? rest[..slashIdx] : rest;
                downloadBytes = ParseAptByteSize(downloadPart);
                continue;
            }

            if (trimmed.StartsWith("After this operation,", StringComparison.OrdinalIgnoreCase))
            {
                long? parsed = ParseAptByteSize(trimmed);
                if (parsed.HasValue)
                {
                    bool freed = trimmed.Contains("will be freed", StringComparison.OrdinalIgnoreCase);
                    diskDeltaBytes = freed ? -parsed.Value : parsed.Value;
                }
            }
        }

        if (toInstall.Count == 0 && toUpgrade.Count == 0 && toRemove.Count == 0 && toPurge.Count == 0)
        {
            foreach (string pkg in sectionNew)
            {
                AddUnique(toInstall, toInstallSeen, pkg);
            }

            foreach (string pkg in sectionUpgrade)
            {
                AddUnique(toUpgrade, toUpgradeSeen, pkg);
            }

            foreach (string pkg in sectionRemove)
            {
                if (pkg.EndsWith('*'))
                {
                    AddUnique(toPurge, toPurgeSeen, pkg[..^1]);
                }
                else
                {
                    AddUnique(toRemove, toRemoveSeen, pkg);
                }
            }
        }

        summaryLine ??= $"{toUpgrade.Count} upgraded, {toInstall.Count} newly installed, {toRemove.Count + toPurge.Count} to remove and {keptBack.Count} not upgraded.";

        return new PackageOperationPreviewDto(
            succeeded,
            toInstall,
            toUpgrade,
            toRemove,
            toPurge,
            keptBack,
            downloadBytes,
            diskDeltaBytes,
            summaryLine,
            raw);
    }

    private static void ParseInstLine(
        string line,
        List<string> toInstall,
        HashSet<string> toInstallSeen,
        List<string> toUpgrade,
        HashSet<string> toUpgradeSeen)
    {
        string rest = line[5..].TrimStart();
        int spaceIdx = rest.IndexOf(' ');
        if (spaceIdx <= 0)
        {
            return;
        }

        string pkg = rest[..spaceIdx];
        string afterPkg = rest[(spaceIdx + 1)..].TrimStart();
        if (afterPkg.StartsWith('['))
        {
            AddUnique(toUpgrade, toUpgradeSeen, pkg);
        }
        else
        {
            AddUnique(toInstall, toInstallSeen, pkg);
        }
    }

    public static long? ParseAptByteSize(string? text)
    {
        if (string.IsNullOrWhiteSpace(text))
        {
            return null;
        }

        Match match = ByteSizeRegex().Match(text);
        if (!match.Success)
        {
            return null;
        }

        string numStr = match.Groups["num"].Value.Replace(",", string.Empty, StringComparison.Ordinal);
        if (!double.TryParse(numStr, NumberStyles.Float, CultureInfo.InvariantCulture, out double value))
        {
            return null;
        }

        double multiplier = match.Groups["unit"].Value switch
        {
            "B" => 1d,
            "kB" => 1_000d,
            "MB" => 1_000_000d,
            "GB" => 1_000_000_000d,
            "TB" => 1_000_000_000_000d,
            "KiB" => 1024d,
            "MiB" => 1024d * 1024d,
            "GiB" => 1024d * 1024d * 1024d,
            "TiB" => 1024d * 1024d * 1024d * 1024d,
            _ => 1d
        };

        return (long)Math.Round(value * multiplier, MidpointRounding.AwayFromZero);
    }

    public static IReadOnlyList<AptRepositoryDto> ParseAptSourceFile(string filePath, string? content)
    {
        if (string.IsNullOrWhiteSpace(content))
        {
            return Array.Empty<AptRepositoryDto>();
        }

        if (filePath.EndsWith(".sources", StringComparison.OrdinalIgnoreCase))
        {
            return ParseDeb822SourcesFile(filePath, content);
        }

        return ParseOneLineListFile(filePath, content);
    }

    private static IReadOnlyList<AptRepositoryDto> ParseOneLineListFile(string filePath, string content)
    {
        var list = new List<AptRepositoryDto>();
        string[] lines = SplitLines(content);
        bool isCustom = PackageValidation.IsCustomUtoolsRepoPath(filePath);

        for (int i = 0; i < lines.Length; i++)
        {
            if (TryParseOneLineListLine(lines[i], out OneLineAptParsed? parsed) && parsed is not null)
            {
                list.Add(new AptRepositoryDto(
                    EntryId: $"{filePath}#L{i + 1}",
                    FilePath: filePath,
                    Format: AptRepositoryFormat.OneLineList,
                    Enabled: parsed.Enabled,
                    Types: parsed.Type,
                    Uris: parsed.Uri,
                    Suites: parsed.Suite,
                    Components: parsed.Components,
                    Comment: parsed.Comment,
                    IsCustomUtoolsFile: isCustom,
                    SignedBy: parsed.SignedBy));
            }
        }

        return list;
    }

    private sealed record OneLineAptParsed(
        bool Enabled,
        string Type,
        string Uri,
        string Suite,
        string Components,
        string? Comment,
        string? SignedBy);

    private static bool TryParseOneLineListLine(string rawLine, out OneLineAptParsed? parsed)
    {
        parsed = null;
        string trimmed = rawLine.Trim();
        if (string.IsNullOrEmpty(trimmed))
        {
            return false;
        }

        bool enabled = true;
        string body = trimmed;
        if (body.StartsWith('#'))
        {
            enabled = false;
            body = body[1..].TrimStart();
            if (body.StartsWith('#'))
            {
                // Double comment (e.g. "## deb ...") is documentation/prose, not a disabled entry.
                return false;
            }
        }

        string? inlineComment = null;
        int inlineHash = FindInlineCommentIndex(body);
        if (inlineHash >= 0)
        {
            inlineComment = NullIfEmpty(body[(inlineHash + 1)..].Trim());
            body = body[..inlineHash].TrimEnd();
        }

        List<string> tokens = TokenizeOneLineApt(body);
        if (tokens.Count < 3)
        {
            return false;
        }

        string type = tokens[0];
        if (!string.Equals(type, "deb", StringComparison.Ordinal) &&
            !string.Equals(type, "deb-src", StringComparison.Ordinal))
        {
            return false;
        }

        int idx = 1;
        string? signedBy = null;
        if (tokens[idx].StartsWith('[') && tokens[idx].EndsWith(']'))
        {
            string optionsInner = tokens[idx][1..^1];
            foreach (string opt in optionsInner.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries))
            {
                int eqIdx = opt.IndexOf('=');
                if (eqIdx > 0 && string.Equals(opt[..eqIdx], "signed-by", StringComparison.OrdinalIgnoreCase))
                {
                    signedBy = NullIfEmpty(opt[(eqIdx + 1)..].Trim());
                }
            }

            idx++;
        }

        if (idx + 1 >= tokens.Count)
        {
            return false;
        }

        string uri = tokens[idx];
        if (!LooksLikeAptUri(uri))
        {
            return false;
        }

        string suite = tokens[idx + 1];
        string components = idx + 2 < tokens.Count
            ? string.Join(' ', tokens.Skip(idx + 2))
            : string.Empty;

        parsed = new OneLineAptParsed(enabled, type, uri, suite, components, inlineComment, signedBy);
        return true;
    }

    private static List<string> TokenizeOneLineApt(string text)
    {
        var tokens = new List<string>();
        int i = 0;
        while (i < text.Length)
        {
            while (i < text.Length && char.IsWhiteSpace(text[i]))
            {
                i++;
            }

            if (i >= text.Length)
            {
                break;
            }

            if (text[i] == '[')
            {
                int closeIdx = text.IndexOf(']', i + 1);
                if (closeIdx > i)
                {
                    tokens.Add(text[i..(closeIdx + 1)]);
                    i = closeIdx + 1;
                    continue;
                }
            }

            int start = i;
            while (i < text.Length && !char.IsWhiteSpace(text[i]))
            {
                i++;
            }

            tokens.Add(text[start..i]);
        }

        return tokens;
    }

    private static bool LooksLikeAptUri(string token)
    {
        return token.Contains("://", StringComparison.Ordinal) ||
               token.StartsWith("file:", StringComparison.OrdinalIgnoreCase) ||
               token.StartsWith("cdrom:", StringComparison.OrdinalIgnoreCase) ||
               token.StartsWith("copy:", StringComparison.OrdinalIgnoreCase) ||
               token.StartsWith("mirror:", StringComparison.OrdinalIgnoreCase) ||
               token.StartsWith("mirror+", StringComparison.OrdinalIgnoreCase);
    }

    private static int FindInlineCommentIndex(string body)
    {
        bool inBrackets = false;
        for (int i = 0; i < body.Length; i++)
        {
            char c = body[i];
            if (c == '[')
            {
                inBrackets = true;
            }
            else if (c == ']')
            {
                inBrackets = false;
            }
            else if (c == '#' && !inBrackets && i > 0 && char.IsWhiteSpace(body[i - 1]))
            {
                return i;
            }
        }

        return -1;
    }

    private sealed record Deb822StanzaBlock(
        int StanzaIndex,
        int StartLine,
        int EndLine,
        Dictionary<string, string> Fields,
        string? Comment);

    private static IReadOnlyList<AptRepositoryDto> ParseDeb822SourcesFile(string filePath, string content)
    {
        List<Deb822StanzaBlock> blocks = ExtractDeb822Stanzas(SplitLines(content));
        bool isCustom = PackageValidation.IsCustomUtoolsRepoPath(filePath);
        var list = new List<AptRepositoryDto>(blocks.Count);

        foreach (Deb822StanzaBlock block in blocks)
        {
            block.Fields.TryGetValue("Types", out string? types);
            block.Fields.TryGetValue("URIs", out string? uris);
            block.Fields.TryGetValue("Suites", out string? suites);
            block.Fields.TryGetValue("Components", out string? components);
            block.Fields.TryGetValue("Enabled", out string? enabledVal);
            block.Fields.TryGetValue("Signed-By", out string? signedByVal);

            string? signedBy = null;
            if (!string.IsNullOrWhiteSpace(signedByVal))
            {
                signedBy = signedByVal.Contains("BEGIN PGP PUBLIC KEY BLOCK", StringComparison.Ordinal)
                    ? "(встроенный ключ)"
                    : NullIfEmpty(NormalizeSpaceList(signedByVal));
            }

            bool enabled = ParseDeb822Bool(enabledVal, defaultValue: true);
            string? comment = block.Comment;
            if (string.IsNullOrEmpty(comment) && block.Fields.TryGetValue("X-Repolib-Name", out string? repolibName))
            {
                comment = NullIfEmpty(repolibName.Trim());
            }

            list.Add(new AptRepositoryDto(
                EntryId: $"{filePath}#S{block.StanzaIndex}",
                FilePath: filePath,
                Format: AptRepositoryFormat.Deb822Sources,
                Enabled: enabled,
                Types: NormalizeSpaceList(types ?? "deb"),
                Uris: NormalizeSpaceList(uris ?? string.Empty),
                Suites: NormalizeSpaceList(suites ?? string.Empty),
                Components: NormalizeSpaceList(components ?? string.Empty),
                Comment: comment,
                IsCustomUtoolsFile: isCustom,
                SignedBy: signedBy));
        }

        return list;
    }

    private static List<Deb822StanzaBlock> ExtractDeb822Stanzas(string[] lines)
    {
        var blocks = new List<Deb822StanzaBlock>();
        int i = 0;
        int stanzaIdx = 0;

        while (i < lines.Length)
        {
            while (i < lines.Length && string.IsNullOrWhiteSpace(lines[i]))
            {
                i++;
            }

            if (i >= lines.Length)
            {
                break;
            }

            int start = i;
            while (i < lines.Length && !string.IsNullOrWhiteSpace(lines[i]))
            {
                i++;
            }

            int end = i - 1;
            var fields = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            var comments = new List<string>();
            string? lastKey = null;

            for (int l = start; l <= end; l++)
            {
                string line = lines[l];
                if (line.TrimStart().StartsWith('#'))
                {
                    string commentLine = line.TrimStart()[1..].Trim();
                    if (!string.IsNullOrEmpty(commentLine))
                    {
                        comments.Add(commentLine);
                    }

                    continue;
                }

                if (line[0] is ' ' or '\t')
                {
                    if (lastKey is not null)
                    {
                        string existing = fields[lastKey];
                        fields[lastKey] = string.IsNullOrEmpty(existing)
                            ? line.Trim()
                            : $"{existing} {line.Trim()}";
                    }

                    continue;
                }

                int colon = line.IndexOf(':');
                if (colon > 0)
                {
                    string key = line[..colon].Trim();
                    string val = line[(colon + 1)..].Trim();
                    fields[key] = val;
                    lastKey = key;
                }
            }

            if (fields.ContainsKey("Types") || fields.ContainsKey("URIs") || fields.ContainsKey("Suites"))
            {
                string? commentText = comments.Count > 0 ? string.Join(" ", comments) : null;
                blocks.Add(new Deb822StanzaBlock(stanzaIdx++, start, end, fields, commentText));
            }
        }

        return blocks;
    }

    public static bool TryParseRepositoryEntryId(
        string? entryId,
        out string filePath,
        out AptRepositoryFormat format,
        out int index)
    {
        filePath = string.Empty;
        format = AptRepositoryFormat.OneLineList;
        index = -1;

        if (string.IsNullOrWhiteSpace(entryId))
        {
            return false;
        }

        int hashIdx = entryId.LastIndexOf('#');
        if (hashIdx <= 0 || hashIdx + 2 >= entryId.Length)
        {
            return false;
        }

        filePath = entryId[..hashIdx];
        if (!filePath.StartsWith('/') || filePath.Contains("..", StringComparison.Ordinal))
        {
            return false;
        }

        char kind = entryId[hashIdx + 1];
        string numPart = entryId[(hashIdx + 2)..];
        if (!int.TryParse(numPart, NumberStyles.Integer, CultureInfo.InvariantCulture, out int parsedNum))
        {
            return false;
        }

        if (kind == 'L' && parsedNum >= 1)
        {
            format = AptRepositoryFormat.OneLineList;
            index = parsedNum;
            return true;
        }

        if (kind == 'S' && parsedNum >= 0)
        {
            format = AptRepositoryFormat.Deb822Sources;
            index = parsedNum;
            return true;
        }

        return false;
    }

    public static bool TryToggleAptSourceEntry(
        string filePath,
        string content,
        string entryId,
        bool enabled,
        out string updatedContent,
        out string? error)
    {
        updatedContent = content;
        if (!TryParseRepositoryEntryId(entryId, out string idPath, out AptRepositoryFormat format, out int index) ||
            !string.Equals(filePath, idPath, StringComparison.Ordinal))
        {
            error = $"Некорректный идентификатор записи репозитория '{entryId}'.";
            return false;
        }

        bool hadTrailingNewline = content.EndsWith('\n');
        var lines = new List<string>(SplitLines(content));
        if (hadTrailingNewline && lines.Count > 0 && lines[^1].Length == 0)
        {
            lines.RemoveAt(lines.Count - 1);
        }

        if (format == AptRepositoryFormat.OneLineList)
        {
            int lineIndex = index - 1;
            if (lineIndex < 0 || lineIndex >= lines.Count)
            {
                error = $"Запись репозитория '{entryId}' не найдена (строка вне диапазона).";
                return false;
            }

            string targetLine = lines[lineIndex];
            if (!TryParseOneLineListLine(targetLine, out _))
            {
                error = $"Строка {index} в файле '{filePath}' не является корректной APT-записью.";
                return false;
            }

            int indentLen = CountLeadingSpaces(targetLine);
            string indent = indentLen > 0 ? targetLine[..indentLen] : string.Empty;
            string rest = targetLine[indentLen..];

            if (enabled)
            {
                if (rest.StartsWith('#'))
                {
                    rest = rest[1..];
                    if (rest.StartsWith(' '))
                    {
                        rest = rest[1..];
                    }
                    else
                    {
                        rest = rest.TrimStart();
                    }

                    lines[lineIndex] = indent + rest;
                }
            }
            else
            {
                if (!rest.StartsWith('#'))
                {
                    lines[lineIndex] = $"{indent}# {rest}";
                }
            }

            updatedContent = JoinLines(lines, hadTrailingNewline);
            error = null;
            return true;
        }

        List<Deb822StanzaBlock> blocks = ExtractDeb822Stanzas([.. lines]);
        Deb822StanzaBlock? matched = blocks.FirstOrDefault(b => b.StanzaIndex == index);
        if (matched is null)
        {
            error = $"Секция DEB822 #{index} в файле '{filePath}' не найдена.";
            return false;
        }

        string enabledLine = enabled ? "Enabled: yes" : "Enabled: no";
        int existingEnabledLine = -1;
        for (int l = matched.StartLine; l <= matched.EndLine; l++)
        {
            string line = lines[l];
            if (line.TrimStart().StartsWith('#') || (line.Length > 0 && char.IsWhiteSpace(line[0])))
            {
                continue;
            }

            int colon = line.IndexOf(':');
            if (colon > 0 && string.Equals(line[..colon].Trim(), "Enabled", StringComparison.OrdinalIgnoreCase))
            {
                existingEnabledLine = l;
                break;
            }
        }

        if (existingEnabledLine >= 0)
        {
            lines[existingEnabledLine] = enabledLine;
        }
        else
        {
            lines.Insert(matched.EndLine + 1, enabledLine);
        }

        updatedContent = JoinLines(lines, hadTrailingNewline);
        error = null;
        return true;
    }

    public static string BuildCustomSourcesFileContent(AddAptRepositoryRequest request, string? resolvedSignedByPath = null)
    {
        string normalizedComponents = NormalizeSpaceList(request.Components);
        var sb = new StringBuilder();
        sb.Append("# Managed by UTools\n");
        sb.Append("Types: ");
        sb.Append(request.IncludeSourcePackages ? "deb deb-src" : "deb");
        sb.Append('\n');
        sb.Append("URIs: ");
        sb.Append(request.Uri.Trim());
        sb.Append('\n');
        sb.Append("Suites: ");
        sb.Append(request.Suite.Trim());
        sb.Append('\n');
        sb.Append("Components: ");
        sb.Append(normalizedComponents);
        sb.Append('\n');

        if (!string.IsNullOrWhiteSpace(request.Architectures))
        {
            sb.Append("Architectures: ");
            sb.Append(NormalizeSpaceList(request.Architectures));
            sb.Append('\n');
        }

        if (!string.IsNullOrWhiteSpace(resolvedSignedByPath))
        {
            sb.Append("Signed-By: ");
            sb.Append(resolvedSignedByPath.Trim());
            sb.Append('\n');
        }

        return sb.ToString();
    }

    public static string BuildCustomListFileContent(AddAptRepositoryRequest request, string? resolvedSignedByPath = null)
    {
        string normalizedComponents = NormalizeSpaceList(request.Components);
        string options = string.IsNullOrWhiteSpace(resolvedSignedByPath)
            ? string.Empty
            : $"[signed-by={resolvedSignedByPath.Trim()}] ";

        var sb = new StringBuilder();
        sb.Append("# Managed by UTools\n");
        sb.Append("deb ");
        sb.Append(options);
        sb.Append(request.Uri.Trim());
        sb.Append(' ');
        sb.Append(request.Suite.Trim());
        sb.Append(' ');
        sb.Append(normalizedComponents);
        sb.Append('\n');

        if (request.IncludeSourcePackages)
        {
            sb.Append("deb-src ");
            sb.Append(options);
            sb.Append(request.Uri.Trim());
            sb.Append(' ');
            sb.Append(request.Suite.Trim());
            sb.Append(' ');
            sb.Append(normalizedComponents);
            sb.Append('\n');
        }

        return sb.ToString();
    }

    public static bool TryClassifyOpenPgpPublicKey(
        byte[]? rawBytes,
        out bool isAsciiArmored,
        out string? normalizedArmoredText,
        out string? error)
    {
        isAsciiArmored = false;
        normalizedArmoredText = null;

        if (rawBytes is null || rawBytes.Length == 0 || rawBytes.Length > 512 * 1024)
        {
            error = "Файл GPG-ключа пуст или превышает допустимый размер (512 КБ).";
            return false;
        }

        string text = Encoding.UTF8.GetString(rawBytes);
        if (text.Contains("-----BEGIN PGP PRIVATE KEY BLOCK-----", StringComparison.Ordinal))
        {
            error = "Получен приватный GPG-ключ вместо публичного.";
            return false;
        }

        if (text.Contains("-----BEGIN PGP PUBLIC KEY BLOCK-----", StringComparison.Ordinal) &&
            text.Contains("-----END PGP PUBLIC KEY BLOCK-----", StringComparison.Ordinal))
        {
            isAsciiArmored = true;
            normalizedArmoredText = text.Replace("\r\n", "\n", StringComparison.Ordinal).TrimEnd() + "\n";
            error = null;
            return true;
        }

        // Reject UTF-8 BOM and plain text/HTML responses; binary OpenPGP packets always have bit 7 set on byte 0 (RFC 4880).
        if (rawBytes.Length >= 3 && rawBytes[0] == 0xEF && rawBytes[1] == 0xBB && rawBytes[2] == 0xBF)
        {
            error = "Загруженный файл не является корректным публичным OpenPGP-ключом.";
            return false;
        }

        if (rawBytes.Length < 32 || (rawBytes[0] & 0x80) == 0)
        {
            error = "Загруженный файл не является корректным публичным OpenPGP-ключом.";
            return false;
        }

        error = null;
        return true;
    }

    public static IReadOnlyList<AptHistoryEntryDto> ParseAptHistoryLog(string? content, int maxEntries)
    {
        if (string.IsNullOrWhiteSpace(content) || maxEntries <= 0)
        {
            return Array.Empty<AptHistoryEntryDto>();
        }

        var entries = new List<AptHistoryEntryDto>();
        string[] lines = SplitLines(content);
        var stanzaLines = new List<string>();

        void FlushStanza()
        {
            if (stanzaLines.Count == 0)
            {
                return;
            }

            AptHistoryEntryDto? entry = ParseSingleHistoryStanza(stanzaLines);
            if (entry is not null)
            {
                entries.Add(entry);
            }

            stanzaLines.Clear();
        }

        foreach (string line in lines)
        {
            if (string.IsNullOrWhiteSpace(line))
            {
                FlushStanza();
            }
            else
            {
                stanzaLines.Add(line);
            }
        }

        FlushStanza();
        entries.Reverse();

        if (entries.Count > maxEntries)
        {
            return entries.Take(maxEntries).ToArray();
        }

        return entries;
    }

    private static AptHistoryEntryDto? ParseSingleHistoryStanza(List<string> lines)
    {
        DateTimeOffset? startDate = null;
        DateTimeOffset? endDate = null;
        string? commandLine = null;
        string? requestedBy = null;
        IReadOnlyList<string> installed = Array.Empty<string>();
        IReadOnlyList<string> upgraded = Array.Empty<string>();
        IReadOnlyList<string> removed = Array.Empty<string>();
        IReadOnlyList<string> purged = Array.Empty<string>();

        foreach (string line in lines)
        {
            int colon = line.IndexOf(':');
            if (colon <= 0)
            {
                continue;
            }

            string key = line[..colon].Trim();
            string val = line[(colon + 1)..].Trim();

            switch (key)
            {
                case "Start-Date":
                    startDate = ParseAptDateTime(val);
                    break;
                case "End-Date":
                    endDate = ParseAptDateTime(val);
                    break;
                case "Commandline":
                    commandLine = NullIfEmpty(val);
                    break;
                case "Requested-By":
                    requestedBy = NullIfEmpty(val);
                    break;
                case "Install":
                    installed = ParseHistoryPackageList(val);
                    break;
                case "Upgrade":
                    upgraded = ParseHistoryPackageList(val);
                    break;
                case "Remove":
                    removed = ParseHistoryPackageList(val);
                    break;
                case "Purge":
                    purged = ParseHistoryPackageList(val);
                    break;
            }
        }

        if (startDate is null &&
            endDate is null &&
            commandLine is null &&
            installed.Count == 0 &&
            upgraded.Count == 0 &&
            removed.Count == 0 &&
            purged.Count == 0)
        {
            return null;
        }

        AptHistoryOperation operation = InferHistoryOperation(commandLine, installed, upgraded, removed, purged);
        return new AptHistoryEntryDto(
            startDate,
            endDate,
            operation,
            commandLine,
            requestedBy,
            installed,
            upgraded,
            removed,
            purged);
    }

    public static IReadOnlyList<string> ParseHistoryPackageList(string? value)
    {
        if (string.IsNullOrWhiteSpace(value))
        {
            return Array.Empty<string>();
        }

        var items = new List<string>();
        int depth = 0;
        int start = 0;

        for (int i = 0; i < value.Length; i++)
        {
            char c = value[i];
            if (c == '(')
            {
                depth++;
            }
            else if (c == ')' && depth > 0)
            {
                depth--;
            }
            else if (c == ',' && depth == 0)
            {
                string? pkg = ExtractPackageFromHistoryItem(value[start..i]);
                if (pkg is not null)
                {
                    items.Add(pkg);
                }

                start = i + 1;
            }
        }

        if (start < value.Length)
        {
            string? pkg = ExtractPackageFromHistoryItem(value[start..]);
            if (pkg is not null)
            {
                items.Add(pkg);
            }
        }

        return items;
    }

    private static string? ExtractPackageFromHistoryItem(string item)
    {
        string trimmed = item.Trim();
        if (string.IsNullOrEmpty(trimmed))
        {
            return null;
        }

        int parenIdx = trimmed.IndexOf('(');
        string namePart = (parenIdx >= 0 ? trimmed[..parenIdx] : trimmed).Trim();
        return string.IsNullOrEmpty(namePart) ? null : namePart;
    }

    private static AptHistoryOperation InferHistoryOperation(
        string? commandLine,
        IReadOnlyList<string> installed,
        IReadOnlyList<string> upgraded,
        IReadOnlyList<string> removed,
        IReadOnlyList<string> purged)
    {
        if (!string.IsNullOrWhiteSpace(commandLine))
        {
            if (commandLine.Contains("reinstall", StringComparison.OrdinalIgnoreCase))
            {
                return AptHistoryOperation.Reinstall;
            }

            if (commandLine.Contains("purge", StringComparison.OrdinalIgnoreCase))
            {
                return AptHistoryOperation.Purge;
            }

            if (commandLine.Contains("remove", StringComparison.OrdinalIgnoreCase))
            {
                return AptHistoryOperation.Remove;
            }

            if (commandLine.Contains("upgrade", StringComparison.OrdinalIgnoreCase))
            {
                return AptHistoryOperation.Upgrade;
            }

            if (commandLine.Contains("install", StringComparison.OrdinalIgnoreCase))
            {
                return AptHistoryOperation.Install;
            }
        }

        if (purged.Count > 0)
        {
            return AptHistoryOperation.Purge;
        }

        if (removed.Count > 0 && installed.Count == 0 && upgraded.Count == 0)
        {
            return AptHistoryOperation.Remove;
        }

        if (upgraded.Count > 0)
        {
            return AptHistoryOperation.Upgrade;
        }

        if (installed.Count > 0)
        {
            return AptHistoryOperation.Install;
        }

        return AptHistoryOperation.Other;
    }

    private static DateTimeOffset? ParseAptDateTime(string text)
    {
        string normalized = NormalizeSpaceList(text);
        if (DateTimeOffset.TryParse(
                normalized,
                CultureInfo.InvariantCulture,
                DateTimeStyles.AssumeLocal,
                out DateTimeOffset parsed))
        {
            return parsed;
        }

        return null;
    }

    public static AutoUpdateSettingsDto ParseAutoUpdateSettings(
        bool isUnattendedUpgradesInstalled,
        bool timersActive,
        params string?[] orderedAptConfContents)
    {
        int updatePackageListsDays = 0;
        int downloadUpgradeableDays = 0;
        int unattendedUpgradeDays = 0;
        bool removeUnusedDeps = false;
        bool automaticReboot = false;
        string automaticRebootTime = "02:00";
        var origins = new List<string>();

        foreach (string? content in orderedAptConfContents)
        {
            if (string.IsNullOrWhiteSpace(content))
            {
                continue;
            }

            string[] lines = SplitLines(content);
            bool inOriginsBlock = false;

            foreach (string rawLine in lines)
            {
                string line = StripAptConfComments(rawLine).Trim();
                if (string.IsNullOrEmpty(line))
                {
                    continue;
                }

                if (line.StartsWith("#clear ", StringComparison.OrdinalIgnoreCase))
                {
                    string target = line["#clear ".Length..].Trim().TrimEnd(';').Trim();
                    if (target.Equals("Unattended-Upgrade::Allowed-Origins", StringComparison.OrdinalIgnoreCase) ||
                        target.Equals("Unattended-Upgrade::Origins-Pattern", StringComparison.OrdinalIgnoreCase))
                    {
                        origins.Clear();
                    }

                    continue;
                }

                if (inOriginsBlock)
                {
                    if (line.Contains("};", StringComparison.Ordinal) || line == "}")
                    {
                        inOriginsBlock = false;
                    }

                    ExtractQuotedStrings(line, origins);
                    continue;
                }

                if (line.StartsWith("Unattended-Upgrade::Allowed-Origins", StringComparison.OrdinalIgnoreCase) ||
                    line.StartsWith("Unattended-Upgrade::Origins-Pattern", StringComparison.OrdinalIgnoreCase))
                {
                    if (line.Contains('{') && !line.Contains("};", StringComparison.Ordinal))
                    {
                        inOriginsBlock = true;
                    }

                    ExtractQuotedStrings(line, origins);
                    continue;
                }

                if (TryParseAptConfKeyValue(line, out string key, out string val))
                {
                    if (key.Equals("APT::Periodic::Update-Package-Lists", StringComparison.OrdinalIgnoreCase) &&
                        int.TryParse(val, NumberStyles.Integer, CultureInfo.InvariantCulture, out int uDays))
                    {
                        updatePackageListsDays = uDays;
                    }
                    else if (key.Equals("APT::Periodic::Download-Upgradeable-Packages", StringComparison.OrdinalIgnoreCase) &&
                             int.TryParse(val, NumberStyles.Integer, CultureInfo.InvariantCulture, out int dDays))
                    {
                        downloadUpgradeableDays = dDays;
                    }
                    else if (key.Equals("APT::Periodic::Unattended-Upgrade", StringComparison.OrdinalIgnoreCase) &&
                             int.TryParse(val, NumberStyles.Integer, CultureInfo.InvariantCulture, out int uuDays))
                    {
                        unattendedUpgradeDays = uuDays;
                    }
                    else if (key.Equals("Unattended-Upgrade::Remove-Unused-Dependencies", StringComparison.OrdinalIgnoreCase))
                    {
                        removeUnusedDeps = ParseDeb822Bool(val, removeUnusedDeps);
                    }
                    else if (key.Equals("Unattended-Upgrade::Automatic-Reboot", StringComparison.OrdinalIgnoreCase))
                    {
                        automaticReboot = ParseDeb822Bool(val, automaticReboot);
                    }
                    else if (key.Equals("Unattended-Upgrade::Automatic-Reboot-Time", StringComparison.OrdinalIgnoreCase) &&
                             !string.IsNullOrWhiteSpace(val))
                    {
                        automaticRebootTime = val;
                    }
                }
            }
        }

        AutoUpdateMode mode = origins.Any(IsAllUpdatesOriginPattern)
            ? AutoUpdateMode.AllUpdates
            : AutoUpdateMode.SecurityOnly;

        bool enabled = isUnattendedUpgradesInstalled && unattendedUpgradeDays > 0;

        return new AutoUpdateSettingsDto(
            isUnattendedUpgradesInstalled,
            enabled,
            mode,
            removeUnusedDeps,
            automaticReboot,
            automaticRebootTime,
            updatePackageListsDays,
            downloadUpgradeableDays,
            timersActive);
    }

    public static string Serialize20AutoUpgrades(UpdateAutoUpdateSettingsRequest request)
    {
        int updateDays = request.Enabled ? Math.Max(1, request.UpdatePackageListsDays) : Math.Max(0, request.UpdatePackageListsDays);
        int downloadDays = request.Enabled ? Math.Max(0, request.DownloadUpgradeableDays) : 0;
        int unattendedDays = request.Enabled ? 1 : 0;

        var sb = new StringBuilder();
        sb.Append("// Managed by UTools\n");
        sb.Append("APT::Periodic::Update-Package-Lists \"").Append(updateDays.ToString(CultureInfo.InvariantCulture)).Append("\";\n");
        sb.Append("APT::Periodic::Download-Upgradeable-Packages \"").Append(downloadDays.ToString(CultureInfo.InvariantCulture)).Append("\";\n");
        sb.Append("APT::Periodic::AutocleanInterval \"7\";\n");
        sb.Append("APT::Periodic::Unattended-Upgrade \"").Append(unattendedDays.ToString(CultureInfo.InvariantCulture)).Append("\";\n");
        return sb.ToString();
    }

    public static string Serialize52UtoolsUnattended(UpdateAutoUpdateSettingsRequest request, string normalizedRebootTime)
    {
        var sb = new StringBuilder();
        sb.Append("// Managed by UTools\n");
        sb.Append("#clear Unattended-Upgrade::Allowed-Origins;\n");
        sb.Append("#clear Unattended-Upgrade::Origins-Pattern;\n");
        sb.Append("Unattended-Upgrade::Allowed-Origins {\n");
        sb.Append("    \"${distro_id}:${distro_codename}\";\n");
        sb.Append("    \"${distro_id}:${distro_codename}-security\";\n");
        if (request.Mode == AutoUpdateMode.AllUpdates)
        {
            sb.Append("    \"${distro_id}:${distro_codename}-updates\";\n");
        }

        sb.Append("};\n");
        sb.Append("Unattended-Upgrade::Remove-Unused-Dependencies \"").Append(request.RemoveUnusedDependencies ? "true" : "false").Append("\";\n");
        sb.Append("Unattended-Upgrade::Automatic-Reboot \"").Append(request.AutomaticReboot ? "true" : "false").Append("\";\n");
        sb.Append("Unattended-Upgrade::Automatic-Reboot-Time \"").Append(normalizedRebootTime).Append("\";\n");
        return sb.ToString();
    }

    private static bool IsAllUpdatesOriginPattern(string pattern)
    {
        return pattern.Contains("-updates", StringComparison.OrdinalIgnoreCase) ||
               pattern.Contains("-backports", StringComparison.OrdinalIgnoreCase) ||
               pattern.Contains("-proposed", StringComparison.OrdinalIgnoreCase) ||
               pattern.Contains("a=updates", StringComparison.OrdinalIgnoreCase);
    }

    private static string StripAptConfComments(string line)
    {
        bool inQuotes = false;
        for (int i = 0; i < line.Length; i++)
        {
            char c = line[i];
            if (c == '"' && (i == 0 || line[i - 1] != '\\'))
            {
                inQuotes = !inQuotes;
            }
            else if (!inQuotes)
            {
                if (c == '/' && i + 1 < line.Length && line[i + 1] == '/')
                {
                    return line[..i];
                }

                if (c == '#')
                {
                    // Preserve #clear directive at start of statement.
                    string rest = line[i..].TrimStart();
                    if (i == 0 && rest.StartsWith("#clear ", StringComparison.OrdinalIgnoreCase))
                    {
                        return line;
                    }

                    return line[..i];
                }
            }
        }

        return line;
    }

    private static void ExtractQuotedStrings(string line, List<string> target)
    {
        int i = 0;
        while (i < line.Length)
        {
            int start = line.IndexOf('"', i);
            if (start < 0)
            {
                break;
            }

            int end = line.IndexOf('"', start + 1);
            if (end < 0)
            {
                break;
            }

            string inner = line[(start + 1)..end].Trim();
            if (!string.IsNullOrEmpty(inner))
            {
                target.Add(inner);
            }

            i = end + 1;
        }
    }

    private static bool TryParseAptConfKeyValue(string line, out string key, out string val)
    {
        key = string.Empty;
        val = string.Empty;

        string clean = line.TrimEnd().TrimEnd(';').Trim();
        int spaceIdx = -1;
        for (int i = 0; i < clean.Length; i++)
        {
            if (char.IsWhiteSpace(clean[i]))
            {
                spaceIdx = i;
                break;
            }
        }

        if (spaceIdx <= 0)
        {
            return false;
        }

        key = clean[..spaceIdx].Trim();
        val = clean[(spaceIdx + 1)..].Trim().Trim('"');
        return key.Length > 0;
    }

    public static bool TryParseAptStatusLine(string line, out AptStatusProgress? progress)
    {
        progress = null;
        if (string.IsNullOrWhiteSpace(line))
        {
            return false;
        }

        string trimmed = line.Trim();
        string[] parts = trimmed.Split(':', 4);
        if (parts.Length < 4)
        {
            return false;
        }

        AptStatusKind kind = parts[0] switch
        {
            "dlstatus" => AptStatusKind.Download,
            "pmstatus" => AptStatusKind.PackageManager,
            "pmerror" => AptStatusKind.Error,
            "pmconffile" => AptStatusKind.ConfFile,
            _ => AptStatusKind.Other
        };

        if (kind == AptStatusKind.Other)
        {
            return false;
        }

        double? pct = double.TryParse(parts[2], NumberStyles.Float, CultureInfo.InvariantCulture, out double parsedPct)
            ? parsedPct
            : null;

        progress = new AptStatusProgress(kind, parts[1], pct, parts[3].Trim());
        return true;
    }

    public static bool IsDpkgMutatingLogLine(string? line)
    {
        if (string.IsNullOrWhiteSpace(line))
        {
            return false;
        }

        string trimmed = line.TrimStart();
        return trimmed.StartsWith("Unpacking ", StringComparison.Ordinal) ||
               trimmed.StartsWith("Preparing to unpack ", StringComparison.Ordinal) ||
               trimmed.StartsWith("Setting up ", StringComparison.Ordinal) ||
               trimmed.StartsWith("Removing ", StringComparison.Ordinal) ||
               trimmed.StartsWith("Purging ", StringComparison.Ordinal) ||
               trimmed.StartsWith("Processing triggers for ", StringComparison.Ordinal);
    }

    public static string? DetectAptLockHolderProcess(string? psOutput)
    {
        if (string.IsNullOrWhiteSpace(psOutput))
        {
            return null;
        }

        foreach (string rawLine in SplitLines(psOutput))
        {
            string line = rawLine.Trim();
            if (string.IsNullOrEmpty(line))
            {
                continue;
            }

            string[] parts = line.Split((char[]?)null, 3, StringSplitOptions.RemoveEmptyEntries);
            if (parts.Length < 2)
            {
                continue;
            }

            string pid = parts[0];
            string comm = parts[1];
            string args = parts.Length >= 3 ? parts[2] : comm;

            if (comm is not ("apt" or "apt-get" or "dpkg" or "aptitude" or "unattended-upgr" or "unattended-upgrade"))
            {
                continue;
            }

            if (comm is "unattended-upgr" or "unattended-upgrade")
            {
                // unattended-upgrade-shutdown --wait-for-signal runs continuously as a shutdown guard without locking APT.
                if (args.Contains("--wait-for-signal", StringComparison.Ordinal) ||
                    args.Contains("unattended-upgrade-shutdown", StringComparison.Ordinal))
                {
                    continue;
                }
            }

            if (comm == "dpkg")
            {
                if (args.Contains("--audit", StringComparison.Ordinal) ||
                    args.Contains(" -l", StringComparison.Ordinal) ||
                    args.Contains(" -L", StringComparison.Ordinal) ||
                    args.Contains(" -s", StringComparison.Ordinal) ||
                    args.Contains("--list", StringComparison.Ordinal) ||
                    args.Contains("--status", StringComparison.Ordinal) ||
                    args.Contains("--print-architecture", StringComparison.Ordinal))
                {
                    continue;
                }
            }

            if (comm is "apt" or "apt-get")
            {
                bool isReadOnlySim = args.Contains(" -s", StringComparison.Ordinal) ||
                                     args.Contains("--simulate", StringComparison.Ordinal) ||
                                     args.Contains("--just-print", StringComparison.Ordinal) ||
                                     args.Contains(" list ", StringComparison.Ordinal) ||
                                     args.Contains(" show ", StringComparison.Ordinal) ||
                                     args.Contains(" search ", StringComparison.Ordinal) ||
                                     args.Contains(" policy ", StringComparison.Ordinal);
                if (isReadOnlySim)
                {
                    continue;
                }
            }

            return $"{comm} (PID {pid})";
        }

        return null;
    }

    private static bool ParseDeb822Bool(string? value, bool defaultValue)
    {
        if (string.IsNullOrWhiteSpace(value))
        {
            return defaultValue;
        }

        return value.Trim().ToLowerInvariant() switch
        {
            "yes" or "true" or "1" => true,
            "no" or "false" or "0" => false,
            _ => defaultValue
        };
    }

    private static string[] SplitLines(string text)
    {
        return text.Replace("\r\n", "\n", StringComparison.Ordinal).Split('\n');
    }

    private static string JoinLines(List<string> lines, bool appendTrailingNewline)
    {
        string joined = string.Join('\n', lines);
        return appendTrailingNewline ? joined + "\n" : joined;
    }

    private static string NormalizeSpaceList(string text)
    {
        if (string.IsNullOrWhiteSpace(text))
        {
            return string.Empty;
        }

        return string.Join(' ', text.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries));
    }

    private static int CountLeadingSpaces(string text)
    {
        int count = 0;
        while (count < text.Length && (text[count] == ' ' || text[count] == '\t'))
        {
            count++;
        }

        return count;
    }

    private static string? FirstToken(string text)
    {
        int i = 0;
        while (i < text.Length && !char.IsWhiteSpace(text[i]))
        {
            i++;
        }

        return i == 0 ? null : text[..i];
    }

    private static string? ExtractSecondToken(string text)
    {
        string[] parts = text.Split((char[]?)null, 3, StringSplitOptions.RemoveEmptyEntries);
        return parts.Length >= 2 ? parts[1] : null;
    }

    private static void AddUnique(List<string> list, HashSet<string> seen, string item)
    {
        if (!string.IsNullOrWhiteSpace(item) && seen.Add(item))
        {
            list.Add(item);
        }
    }

    private static string? NullIfEmpty(string? value)
    {
        return string.IsNullOrEmpty(value) ? null : value;
    }
}
