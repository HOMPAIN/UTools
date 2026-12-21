using System.Text;
using System.Text.Json;

namespace UTools.Modules.Backups.Internal;

internal static class BackupShellScriptBuilder
{
    public static string BuildFindFingerprintCommand(
        string sourcePath,
        IReadOnlyList<string> excludes,
        bool isSystemSnapshot,
        BackupStoragePaths paths,
        string? targetDirectory)
    {
        ArgumentNullException.ThrowIfNull(excludes);
        ArgumentNullException.ThrowIfNull(paths);

        string normSource = string.IsNullOrWhiteSpace(sourcePath) ? "/" : sourcePath.TrimEnd('/');
        if (normSource.Length == 0)
        {
            normSource = "/";
        }

        var pruneExprs = new List<string>();
        var seenExprs = new HashSet<string>(StringComparer.Ordinal);

        void AddPruneExpr(string expr)
        {
            if (seenExprs.Add(expr))
            {
                pruneExprs.Add(expr);
            }
        }

        foreach (string rawPattern in excludes)
        {
            string? expr = TranslateExcludeToFindPruneExpr(rawPattern, normSource);
            if (expr is not null)
            {
                AddPruneExpr(expr);
            }
        }

        if (isSystemSnapshot && !string.IsNullOrWhiteSpace(targetDirectory))
        {
            string normTarget = targetDirectory.TrimEnd('/');
            if (normTarget.Length > 0 && normTarget != "/" && normTarget != normSource)
            {
                AddPruneExpr($"-path {BackupValidators.EscapeSingleQuoted(normTarget)}");
            }
        }

        var sb = new StringBuilder();
        sb.Append("LC_ALL=C find ");
        sb.Append(BackupValidators.EscapeSingleQuoted(normSource));
        if (isSystemSnapshot)
        {
            sb.Append(" -xdev");
        }

        if (pruneExprs.Count > 0)
        {
            sb.Append(" \\( ");
            sb.Append(string.Join(" -o ", pruneExprs));
            sb.Append(" \\) -prune -o");
        }

        sb.Append(" -printf '%P\\t%y\\t%m\\t%U\\t%G\\t%s\\t%T@\\t%l\\n' 2>/dev/null | LC_ALL=C sort | sha256sum | awk '{print $1}'");
        return sb.ToString();
    }

    public static string BuildRunnerScript(BackupScheduleDto schedule, BackupStoragePaths paths)
    {
        ArgumentNullException.ThrowIfNull(schedule);
        ArgumentNullException.ThrowIfNull(paths);

        bool isSystemSnapshot = schedule.Kind == BackupKind.SystemSnapshot;
        bool isDiskImage = schedule.Kind == BackupKind.SystemDiskImage;
        IReadOnlyList<string> effectiveExcludes = isSystemSnapshot
            ? BackupValidators.BuildSystemExcludes(schedule.TargetDirectory, null, paths)
                .Concat(schedule.ExcludePatterns)
                .Distinct(StringComparer.Ordinal)
                .ToArray()
            : isDiskImage
                ? Array.Empty<string>()
                : schedule.ExcludePatterns;

        string excludesJson = JsonSerializer.Serialize(effectiveExcludes, BackupJson.Options);
        string fingerprintCmd = isDiskImage
            ? string.Empty
            : BuildFindFingerprintCommand(
                schedule.SourcePath,
                effectiveExcludes,
                isSystemSnapshot,
                paths,
                schedule.TargetDirectory);

        string rsyncExcludeArgs = BuildToolExcludeArgs(effectiveExcludes);
        string tarExcludeArgs = BuildToolExcludeArgs(effectiveExcludes);
        string backupPrefix = BackupValidators.BuildBackupPrefix(schedule.Kind, schedule.SourcePath, schedule.SourceDiskDevice);
        bool skipIfUnchanged = !isDiskImage && schedule.SkipIfUnchanged;

        string tarCompFlag = schedule.Compression switch
        {
            BackupCompressionKind.Zstd => "--zstd",
            BackupCompressionKind.Gzip => "-z",
            _ => string.Empty
        };

        string tarExt = schedule.Compression switch
        {
            BackupCompressionKind.Zstd => ".tar.zst",
            BackupCompressionKind.Gzip => ".tar.gz",
            _ => ".tar"
        };

        string fpKey = $"sched_{schedule.ScheduleId}";
        string fpFile = paths.GetFingerprintPath(fpKey);
        string lastDirFile = paths.GetLastDirPath(schedule.ScheduleId);
        string statusFile = paths.GetStatusJsonPath(schedule.ScheduleId);
        string lockFile = $"/run/utools-backup-{schedule.ScheduleId}.lock";

        string esc(string s) => BackupValidators.EscapeSingleQuoted(s);

        var sb = new StringBuilder();
        sb.Append("#!/bin/sh\n");
        sb.Append("set -u\n");
        sb.Append("LC_ALL=C.UTF-8\n");
        sb.Append("LANG=C.UTF-8\n");
        sb.Append("export LC_ALL LANG\n");
        sb.Append("PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/bin:/usr/bin:/sbin\n");
        sb.Append("export PATH\n\n");

        sb.Append("SCHEDULE_ID=").Append(esc(schedule.ScheduleId)).Append('\n');
        sb.Append("TITLE=").Append(esc(schedule.Title)).Append('\n');
        sb.Append("BACKUP_KIND=").Append(esc(schedule.Kind.ToString())).Append('\n');
        sb.Append("BACKUP_PREFIX=").Append(esc(backupPrefix)).Append('\n');
        sb.Append("SOURCE_PATH=").Append(esc(schedule.SourcePath)).Append('\n');
        sb.Append("SOURCE_DISK=").Append(esc(schedule.SourceDiskDevice ?? string.Empty)).Append('\n');
        sb.Append("TARGET_DIR=").Append(esc(schedule.TargetDirectory)).Append('\n');
        sb.Append("COMPRESSION=").Append(esc(schedule.Compression.ToString())).Append('\n');
        sb.Append("SKIP_IF_UNCHANGED=").Append(skipIfUnchanged ? "'1'" : "'0'").Append('\n');
        sb.Append("ITEMS_DIR=").Append(esc(paths.ItemsDir)).Append('\n');
        sb.Append("STATUS_DIR=").Append(esc(paths.StatusDir)).Append('\n');
        sb.Append("FP_DIR=").Append(esc(paths.FingerprintDir)).Append('\n');
        sb.Append("FP_FILE=").Append(esc(fpFile)).Append('\n');
        sb.Append("LASTDIR_FILE=").Append(esc(lastDirFile)).Append('\n');
        sb.Append("STATUS_FILE=").Append(esc(statusFile)).Append('\n');
        sb.Append("LOCK_FILE=").Append(esc(lockFile)).Append('\n');
        sb.Append("EXCLUDES_JSON=").Append(esc(excludesJson)).Append("\n\n");

        sb.Append("mkdir -p \"$ITEMS_DIR\" \"$STATUS_DIR\" \"$FP_DIR\" || exit 1\n\n");

        sb.Append("if command -v flock >/dev/null 2>&1; then\n");
        sb.Append("  exec 9>\"$LOCK_FILE\"\n");
        sb.Append("  if ! flock -n 9; then\n");
        sb.Append("    echo \"Backup schedule $SCHEDULE_ID is already running.\" >&2\n");
        sb.Append("    exit 0\n");
        sb.Append("  fi\n");
        sb.Append("fi\n\n");

        sb.Append("json_escape() {\n");
        sb.Append("  printf '%s' \"$1\" | sed -e 's/\\\\/\\\\\\\\/g' -e 's/\"/\\\\\"/g' -e 's/\t/\\\\t/g' | tr '\\r\\n' '  '\n");
        sb.Append("}\n\n");

        sb.Append("write_atomic() {\n");
        sb.Append("  _dest=\"$1\"\n");
        sb.Append("  _tmp=$(mktemp \"${_dest}.tmp.XXXXXX\") || return 1\n");
        sb.Append("  cat > \"$_tmp\" || { rm -f \"$_tmp\"; return 1; }\n");
        sb.Append("  chmod 0644 \"$_tmp\" || { rm -f \"$_tmp\"; return 1; }\n");
        sb.Append("  mv -f \"$_tmp\" \"$_dest\"\n");
        sb.Append("}\n\n");

        sb.Append("write_status() {\n");
        sb.Append("  _outcome=\"$1\"\n");
        sb.Append("  _msg=$(json_escape \"$2\")\n");
        sb.Append("  _bkp_id=\"$3\"\n");
        sb.Append("  _now=$(date -u +%Y-%m-%dT%H:%M:%SZ)\n");
        sb.Append("  if [ -n \"$_bkp_id\" ]; then\n");
        sb.Append("    _bkp_json=\"\\\"$(json_escape \"$_bkp_id\")\\\"\"\n");
        sb.Append("  else\n");
        sb.Append("    _bkp_json=\"null\"\n");
        sb.Append("  fi\n");
        sb.Append("  printf '{\\n  \"scheduleId\": \"%s\",\\n  \"lastRunAtUtc\": \"%s\",\\n  \"lastOutcome\": \"%s\",\\n  \"lastMessage\": \"%s\",\\n  \"lastCreatedBackupId\": %s\\n}\\n' \\\n");
        sb.Append("    \"$(json_escape \"$SCHEDULE_ID\")\" \"$_now\" \"$(json_escape \"$_outcome\")\" \"$_msg\" \"$_bkp_json\" | write_atomic \"$STATUS_FILE\"\n");
        sb.Append("}\n\n");

        if (isDiskImage)
        {
            sb.Append("if ! { [ -n \"$SOURCE_DISK\" ] && [ -b \"$SOURCE_DISK\" ]; }; then\n");
            sb.Append("  write_status 'Failed' \"Блочное устройство не найдено: $SOURCE_DISK\" ''\n");
            sb.Append("  exit 1\n");
            sb.Append("fi\n\n");
        }
        else
        {
            sb.Append("if [ ! -d \"$SOURCE_PATH\" ]; then\n");
            sb.Append("  write_status 'Failed' \"Исходный каталог не найден: $SOURCE_PATH\" ''\n");
            sb.Append("  exit 1\n");
            sb.Append("fi\n\n");
        }

        sb.Append("NEW_HASH=\"\"\n");
        if (!isDiskImage)
        {
            sb.Append("if [ \"$SKIP_IF_UNCHANGED\" = '1' ]; then\n");
            sb.Append("  NEW_HASH=$(").Append(fingerprintCmd).Append(")\n");
            sb.Append("  if [ -n \"$NEW_HASH\" ] && [ -f \"$FP_FILE\" ]; then\n");
            sb.Append("    PREV_HASH=$(cat \"$FP_FILE\" 2>/dev/null || true)\n");
            sb.Append("    if [ \"$PREV_HASH\" = \"$NEW_HASH\" ]; then\n");
            sb.Append("      write_status 'SkippedNoChanges' 'Изменений не обнаружено — целевой диск не затрагивался' ''\n");
            sb.Append("      exit 0\n");
            sb.Append("    fi\n");
            sb.Append("  fi\n");
            sb.Append("fi\n\n");
        }

        sb.Append("if ! mkdir -p \"$TARGET_DIR\"; then\n");
        sb.Append("  write_status 'Failed' \"Не удалось создать целевой каталог: $TARGET_DIR\" ''\n");
        sb.Append("  exit 1\n");
        sb.Append("fi\n\n");

        sb.Append("STAMP=$(date -u +%Y%m%d%H%M%S)\n");
        sb.Append("BACKUP_ID=\"${BACKUP_PREFIX}_${STAMP}_$$\"\n");
        sb.Append("NOW_UTC=$(date -u +%Y-%m-%dT%H:%M:%SZ)\n");
        sb.Append("USED_HARDLINK=\"\"\n");
        sb.Append("NOTES_TEXT=\"\"\n");
        sb.Append("SIZE_BYTES=0\n\n");

        if (schedule.Kind is BackupKind.FolderRsync or BackupKind.SystemSnapshot)
        {
            sb.Append("WORK_DIR=\"$TARGET_DIR/.tmp-${BACKUP_ID}\"\n");
            sb.Append("FINAL_PATH=\"$TARGET_DIR/${BACKUP_ID}\"\n");
            sb.Append("DOWNLOAD_NAME=\"${BACKUP_ID}.tar.gz\"\n");
            sb.Append("SIDECAR_PATH=\"$FINAL_PATH/.utools-backup.json\"\n");
            sb.Append("SOURCE_SLASH=\"${SOURCE_PATH%/}/\"\n\n");

            sb.Append("PREV_DIR=\"\"\n");
            sb.Append("if [ -f \"$LASTDIR_FILE\" ]; then\n");
            sb.Append("  _cand=$(cat \"$LASTDIR_FILE\" 2>/dev/null || true)\n");
            sb.Append("  if [ -n \"$_cand\" ] && [ -d \"$_cand\" ]; then\n");
            sb.Append("    PREV_DIR=\"$_cand\"\n");
            sb.Append("  fi\n");
            sb.Append("fi\n\n");

            sb.Append("LINK_SUPPORTED=0\n");
            sb.Append("_hl_a=\"$TARGET_DIR/.utools-hl-a-$$\"\n");
            sb.Append("_hl_b=\"$TARGET_DIR/.utools-hl-b-$$\"\n");
            sb.Append("if : > \"$_hl_a\" 2>/dev/null && ln \"$_hl_a\" \"$_hl_b\" 2>/dev/null; then\n");
            sb.Append("  LINK_SUPPORTED=1\n");
            sb.Append("fi\n");
            sb.Append("rm -f \"$_hl_a\" \"$_hl_b\" 2>/dev/null || true\n\n");

            sb.Append("if [ \"$LINK_SUPPORTED\" = '1' ] && [ -n \"$PREV_DIR\" ]; then\n");
            sb.Append("  USED_HARDLINK=\"$PREV_DIR\"\n");
            sb.Append("  rsync -aAXH --numeric-ids --delete").Append(rsyncExcludeArgs).Append(" --link-dest=\"$PREV_DIR\" -- \"$SOURCE_SLASH\" \"$WORK_DIR/\"\n");
            sb.Append("  RC=$?\n");
            sb.Append("  if [ \"$RC\" -ne 0 ] && [ \"$RC\" -ne 24 ]; then\n");
            sb.Append("    rsync -rlptgoDH --numeric-ids --delete").Append(rsyncExcludeArgs).Append(" --link-dest=\"$PREV_DIR\" -- \"$SOURCE_SLASH\" \"$WORK_DIR/\"\n");
            sb.Append("    RC=$?\n");
            sb.Append("  fi\n");
            sb.Append("else\n");
            sb.Append("  rsync -aAXH --numeric-ids --delete").Append(rsyncExcludeArgs).Append(" -- \"$SOURCE_SLASH\" \"$WORK_DIR/\"\n");
            sb.Append("  RC=$?\n");
            sb.Append("  if [ \"$RC\" -ne 0 ] && [ \"$RC\" -ne 24 ]; then\n");
            sb.Append("    rsync -rlptgoDH --numeric-ids --delete").Append(rsyncExcludeArgs).Append(" -- \"$SOURCE_SLASH\" \"$WORK_DIR/\"\n");
            sb.Append("    RC=$?\n");
            sb.Append("  fi\n");
            sb.Append("fi\n\n");

            sb.Append("if [ \"$RC\" -ne 0 ] && [ \"$RC\" -ne 24 ]; then\n");
            sb.Append("  rm -rf \"$WORK_DIR\" 2>/dev/null || true\n");
            sb.Append("  write_status 'Failed' \"rsync завершился с кодом $RC\" ''\n");
            sb.Append("  exit 1\n");
            sb.Append("fi\n\n");

            sb.Append("if ! mv -f \"$WORK_DIR\" \"$FINAL_PATH\"; then\n");
            sb.Append("  rm -rf \"$WORK_DIR\" 2>/dev/null || true\n");
            sb.Append("  write_status 'Failed' 'Не удалось переместить снимок в целевой каталог' ''\n");
            sb.Append("  exit 1\n");
            sb.Append("fi\n\n");

            sb.Append("printf '%s' \"$FINAL_PATH\" | write_atomic \"$LASTDIR_FILE\" || true\n");
            sb.Append("SIZE_BYTES=$(du -sb \"$FINAL_PATH\" 2>/dev/null | awk '{print $1}')\n");
            sb.Append("case \"$SIZE_BYTES\" in ''|*[!0-9]*) SIZE_BYTES=0 ;; esac\n\n");
        }
        else if (isDiskImage)
        {
            string imgExt = schedule.Compression switch
            {
                BackupCompressionKind.Zstd => ".img.zst",
                BackupCompressionKind.Gzip => ".img.gz",
                _ => ".img"
            };

            sb.Append("WORK_FILE=\"$TARGET_DIR/.tmp-${BACKUP_ID}").Append(imgExt).Append("\"\n");
            sb.Append("FINAL_PATH=\"$TARGET_DIR/${BACKUP_ID}").Append(imgExt).Append("\"\n");
            sb.Append("DDRC_FILE=\"$TARGET_DIR/.tmp-${BACKUP_ID}.ddrc\"\n");
            sb.Append("DOWNLOAD_NAME=\"${BACKUP_ID}").Append(imgExt).Append("\"\n");
            sb.Append("SIDECAR_PATH=\"${FINAL_PATH}.utools.json\"\n\n");

            sb.Append("sync || true\n");
            sb.Append("NOTES_TEXT=$(sfdisk -d \"$SOURCE_DISK\" 2>/dev/null || true)\n\n");

            switch (schedule.Compression)
            {
                case BackupCompressionKind.Zstd:
                    sb.Append("{ dd if=\"$SOURCE_DISK\" bs=4M status=none; echo $? > \"$DDRC_FILE\"; } | zstd -T0 -1 -f -o \"$WORK_FILE\"\n");
                    break;
                case BackupCompressionKind.Gzip:
                    sb.Append("{ dd if=\"$SOURCE_DISK\" bs=4M status=none; echo $? > \"$DDRC_FILE\"; } | gzip -1 -c > \"$WORK_FILE\"\n");
                    break;
                default:
                    sb.Append("dd if=\"$SOURCE_DISK\" of=\"$WORK_FILE\" bs=4M status=none; echo $? > \"$DDRC_FILE\"\n");
                    break;
            }

            sb.Append("RC=$?\n");
            sb.Append("DD_RC=$(cat \"$DDRC_FILE\" 2>/dev/null || echo 1)\n");
            sb.Append("rm -f \"$DDRC_FILE\" 2>/dev/null || true\n\n");

            sb.Append("if [ \"$RC\" -ne 0 ] || [ \"$DD_RC\" -ne 0 ] || [ ! -s \"$WORK_FILE\" ]; then\n");
            sb.Append("  rm -f \"$WORK_FILE\" 2>/dev/null || true\n");
            sb.Append("  write_status 'Failed' \"Ошибка создания образа диска (rc=$RC, dd=$DD_RC)\" ''\n");
            sb.Append("  exit 1\n");
            sb.Append("fi\n\n");

            sb.Append("if ! mv -f \"$WORK_FILE\" \"$FINAL_PATH\"; then\n");
            sb.Append("  rm -f \"$WORK_FILE\" 2>/dev/null || true\n");
            sb.Append("  write_status 'Failed' 'Не удалось переместить образ диска в целевой каталог' ''\n");
            sb.Append("  exit 1\n");
            sb.Append("fi\n\n");

            sb.Append("SIZE_BYTES=$(stat -c %s \"$FINAL_PATH\" 2>/dev/null || echo 0)\n");
            sb.Append("case \"$SIZE_BYTES\" in ''|*[!0-9]*) SIZE_BYTES=0 ;; esac\n\n");
        }
        else
        {
            sb.Append("WORK_FILE=\"$TARGET_DIR/.tmp-${BACKUP_ID}").Append(tarExt).Append("\"\n");
            sb.Append("FINAL_PATH=\"$TARGET_DIR/${BACKUP_ID}").Append(tarExt).Append("\"\n");
            sb.Append("DOWNLOAD_NAME=\"${BACKUP_ID}").Append(tarExt).Append("\"\n");
            sb.Append("SIDECAR_PATH=\"${FINAL_PATH}.utools.json\"\n\n");

            sb.Append("tar --acls --xattrs --numeric-owner");
            if (!string.IsNullOrEmpty(tarCompFlag))
            {
                sb.Append(' ').Append(tarCompFlag);
            }

            sb.Append(tarExcludeArgs);
            sb.Append(" -cf \"$WORK_FILE\" -C \"$SOURCE_PATH\" .\n");
            sb.Append("RC=$?\n");
            sb.Append("if [ \"$RC\" -ne 0 ] && { [ \"$RC\" -ne 1 ] || [ ! -s \"$WORK_FILE\" ]; }; then\n");
            sb.Append("  rm -f \"$WORK_FILE\" 2>/dev/null || true\n");
            sb.Append("  write_status 'Failed' \"tar завершился с кодом $RC\" ''\n");
            sb.Append("  exit 1\n");
            sb.Append("fi\n\n");

            sb.Append("if ! mv -f \"$WORK_FILE\" \"$FINAL_PATH\"; then\n");
            sb.Append("  rm -f \"$WORK_FILE\" 2>/dev/null || true\n");
            sb.Append("  write_status 'Failed' 'Не удалось переместить архив в целевой каталог' ''\n");
            sb.Append("  exit 1\n");
            sb.Append("fi\n\n");

            sb.Append("SIZE_BYTES=$(stat -c %s \"$FINAL_PATH\" 2>/dev/null || echo 0)\n");
            sb.Append("case \"$SIZE_BYTES\" in ''|*[!0-9]*) SIZE_BYTES=0 ;; esac\n\n");
        }

        sb.Append("if [ -n \"$USED_HARDLINK\" ]; then\n");
        sb.Append("  HARDLINK_JSON=\"\\\"$(json_escape \"$USED_HARDLINK\")\\\"\"\n");
        sb.Append("else\n");
        sb.Append("  HARDLINK_JSON=\"null\"\n");
        sb.Append("fi\n\n");

        if (isDiskImage)
        {
            sb.Append("if [ -n \"$SOURCE_DISK\" ]; then\n");
            sb.Append("  SOURCE_DISK_JSON=\"\\\"$(json_escape \"$SOURCE_DISK\")\\\"\"\n");
            sb.Append("else\n");
            sb.Append("  SOURCE_DISK_JSON=\"null\"\n");
            sb.Append("fi\n\n");
        }
        else
        {
            sb.Append("SOURCE_DISK_JSON=\"null\"\n\n");
        }

        sb.Append("if [ -n \"$NOTES_TEXT\" ]; then\n");
        sb.Append("  NOTES_JSON=\"\\\"$(json_escape \"$NOTES_TEXT\")\\\"\"\n");
        sb.Append("else\n");
        sb.Append("  NOTES_JSON=\"null\"\n");
        sb.Append("fi\n\n");

        sb.Append("ITEM_JSON=$(printf '{\\n  \"backupId\": \"%s\",\\n  \"title\": \"%s\",\\n  \"kind\": \"%s\",\\n  \"origin\": \"Scheduled\",\\n  \"scheduleId\": \"%s\",\\n  \"createdAtUtc\": \"%s\",\\n  \"sourcePath\": \"%s\",\\n  \"sourceDiskDevice\": %s,\\n  \"targetDirectory\": \"%s\",\\n  \"artifactPath\": \"%s\",\\n  \"downloadFileName\": \"%s\",\\n  \"compression\": \"%s\",\\n  \"sizeBytes\": %s,\\n  \"usedHardlinkBase\": %s,\\n  \"excludePatterns\": %s,\\n  \"notes\": %s\\n}\\n' \\\n");
        sb.Append("  \"$(json_escape \"$BACKUP_ID\")\" \\\n");
        sb.Append("  \"$(json_escape \"$TITLE\")\" \\\n");
        sb.Append("  \"$(json_escape \"$BACKUP_KIND\")\" \\\n");
        sb.Append("  \"$(json_escape \"$SCHEDULE_ID\")\" \\\n");
        sb.Append("  \"$NOW_UTC\" \\\n");
        sb.Append("  \"$(json_escape \"$SOURCE_PATH\")\" \\\n");
        sb.Append("  \"$SOURCE_DISK_JSON\" \\\n");
        sb.Append("  \"$(json_escape \"$TARGET_DIR\")\" \\\n");
        sb.Append("  \"$(json_escape \"$FINAL_PATH\")\" \\\n");
        sb.Append("  \"$(json_escape \"$DOWNLOAD_NAME\")\" \\\n");
        sb.Append("  \"$(json_escape \"$COMPRESSION\")\" \\\n");
        sb.Append("  \"$SIZE_BYTES\" \\\n");
        sb.Append("  \"$HARDLINK_JSON\" \\\n");
        sb.Append("  \"$EXCLUDES_JSON\" \\\n");
        sb.Append("  \"$NOTES_JSON\")\n\n");

        sb.Append("printf '%s\\n' \"$ITEM_JSON\" | write_atomic \"$SIDECAR_PATH\" || true\n");
        sb.Append("printf '%s\\n' \"$ITEM_JSON\" | write_atomic \"$ITEMS_DIR/${BACKUP_ID}.json\" || {\n");
        sb.Append("  write_status 'Failed' 'Не удалось сохранить метаданные резервной копии' ''\n");
        sb.Append("  exit 1\n");
        sb.Append("}\n\n");

        sb.Append("if [ -n \"$NEW_HASH\" ]; then\n");
        sb.Append("  printf '%s' \"$NEW_HASH\" | write_atomic \"$FP_FILE\" || true\n");
        sb.Append("fi\n\n");

        sb.Append("write_status 'Succeeded' \"Резервная копия создана: $BACKUP_ID\" \"$BACKUP_ID\"\n");
        sb.Append("exit 0\n");
        return sb.ToString();
    }

    public static string BuildSystemdServiceUnit(BackupScheduleDto schedule, BackupStoragePaths paths)
    {
        ArgumentNullException.ThrowIfNull(schedule);
        ArgumentNullException.ThrowIfNull(paths);

        string safeTitle = SanitizeSystemdText(schedule.Title);
        string runnerPath = paths.GetRunnerScriptPath(schedule.ScheduleId);

        var sb = new StringBuilder();
        sb.Append("[Unit]\n");
        sb.Append("Description=UTools Backup: ").Append(safeTitle).Append('\n');
        sb.Append("After=local-fs.target network-online.target\n\n");
        sb.Append("[Service]\n");
        sb.Append("Type=oneshot\n");
        sb.Append("ExecStart=/bin/sh ").Append(QuoteSystemdExecArg(runnerPath)).Append('\n');
        sb.Append("Nice=19\n");
        sb.Append("IOSchedulingClass=idle\n");
        sb.Append("PrivateTmp=no\n");
        return sb.ToString();
    }

    public static string BuildSystemdTimerUnit(BackupScheduleDto schedule)
    {
        ArgumentNullException.ThrowIfNull(schedule);

        string safeTitle = SanitizeSystemdText(schedule.Title);
        string serviceUnit = $"utools-backup-{schedule.ScheduleId}.service";

        var sb = new StringBuilder();
        sb.Append("[Unit]\n");
        sb.Append("Description=UTools Backup Timer: ").Append(safeTitle).Append("\n\n");
        sb.Append("[Timer]\n");
        sb.Append("OnCalendar=").Append(SanitizeSystemdText(schedule.ResolvedOnCalendar)).Append('\n');
        sb.Append("Persistent=true\n");
        sb.Append("Unit=").Append(serviceUnit).Append("\n\n");
        sb.Append("[Install]\n");
        sb.Append("WantedBy=timers.target\n");
        return sb.ToString();
    }

    private static string BuildToolExcludeArgs(IReadOnlyList<string> excludes)
    {
        if (excludes.Count == 0)
        {
            return string.Empty;
        }

        var sb = new StringBuilder();
        foreach (string pattern in excludes)
        {
            sb.Append(" --exclude=");
            sb.Append(BackupValidators.EscapeSingleQuoted(pattern));
        }

        return sb.ToString();
    }

    private static string? TranslateExcludeToFindPruneExpr(string rawPattern, string normSource)
    {
        string pattern = rawPattern.Trim();
        if (pattern.Length == 0)
        {
            return null;
        }

        if (pattern.StartsWith("**/", StringComparison.Ordinal))
        {
            string inner = pattern[3..];
            if (inner.EndsWith("/**", StringComparison.Ordinal))
            {
                inner = inner[..^3];
            }
            else if (inner.EndsWith("/*", StringComparison.Ordinal))
            {
                inner = inner[..^2];
            }

            inner = inner.Trim('/');
            if (inner.Length == 0)
            {
                return null;
            }

            return !inner.Contains('/')
                ? $"-name {BackupValidators.EscapeSingleQuoted(inner)}"
                : $"-path {BackupValidators.EscapeSingleQuoted("*" + inner)}";
        }

        if (pattern.EndsWith("/**", StringComparison.Ordinal))
        {
            string basePath = pattern[..^3].TrimEnd('/');
            if (basePath.Length == 0 || basePath == normSource)
            {
                return null;
            }

            return FormatFindPathOrName(basePath, normSource);
        }

        if (pattern.EndsWith("/*", StringComparison.Ordinal))
        {
            string basePath = pattern[..^2].TrimEnd('/');
            if (basePath.Length == 0 || basePath == normSource)
            {
                return null;
            }

            return FormatFindPathOrName(basePath, normSource);
        }

        if (pattern.StartsWith('/'))
        {
            string trimmed = pattern.TrimEnd('/');
            if (trimmed.Length == 0 || trimmed == normSource)
            {
                return null;
            }

            return $"-path {BackupValidators.EscapeSingleQuoted(trimmed)}";
        }

        if (pattern.Contains('/'))
        {
            string rel = pattern.TrimStart('.', '/').TrimEnd('/');
            if (rel.Length == 0)
            {
                return null;
            }

            string full = normSource == "/" ? $"/{rel}" : $"{normSource}/{rel}";
            return $"-path {BackupValidators.EscapeSingleQuoted(full)}";
        }

        return $"-name {BackupValidators.EscapeSingleQuoted(pattern)}";
    }

    private static string FormatFindPathOrName(string pathOrName, string normSource)
    {
        if (pathOrName.StartsWith('/'))
        {
            return $"-path {BackupValidators.EscapeSingleQuoted(pathOrName)}";
        }

        if (pathOrName.Contains('/'))
        {
            string rel = pathOrName.TrimStart('.', '/');
            string full = normSource == "/" ? $"/{rel}" : $"{normSource}/{rel}";
            return $"-path {BackupValidators.EscapeSingleQuoted(full)}";
        }

        return $"-name {BackupValidators.EscapeSingleQuoted(pathOrName)}";
    }

    private static string SanitizeSystemdText(string value)
    {
        return value.Replace('\0', ' ').Replace('\r', ' ').Replace('\n', ' ').Trim();
    }

    private static string QuoteSystemdExecArg(string arg)
    {
        return arg.Contains(' ') ? $"\"{arg.Replace("\"", "\\\"", StringComparison.Ordinal)}\"" : arg;
    }
}
