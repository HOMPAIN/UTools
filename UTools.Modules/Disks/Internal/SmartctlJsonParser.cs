using System.Globalization;
using System.Text.Json;

namespace UTools.Modules.Disks.Internal;

internal static class SmartctlJsonParser
{
    private static readonly Dictionary<int, string> AtaAttributeRussianNames = new()
    {
        [1] = "Ошибки чтения (Raw Read Error Rate)",
        [3] = "Время раскрутки шпинделя (Spin-Up Time)",
        [4] = "Число запусков/остановок (Start/Stop Count)",
        [5] = "Переназначенные секторы (Reallocated Sectors)",
        [7] = "Ошибки позиционирования (Seek Error Rate)",
        [9] = "Время наработки, ч (Power-On Hours)",
        [10] = "Повторные попытки раскрутки (Spin Retry Count)",
        [12] = "Циклы включения питания (Power Cycle Count)",
        [177] = "Уровень износа ячеек (Wear Leveling Count)",
        [184] = "Ошибки сквозного контроля (End-to-End Error)",
        [187] = "Неисправимые ошибки (Reported Uncorrectable)",
        [188] = "Таймауты команд (Command Timeout)",
        [190] = "Температура воздушного потока (Airflow Temp)",
        [194] = "Температура накопителя (Temperature)",
        [195] = "Исправлено аппарат. ECC (Hardware ECC Recovered)",
        [196] = "События переназначения (Reallocation Event Count)",
        [197] = "Нестабильные секторы (Current Pending Sector)",
        [198] = "Неисправимые секторы (Offline Uncorrectable)",
        [199] = "Ошибки CRC кабеля/шины (UDMA CRC Error Count)",
        [202] = "Остаточный ресурс SSD (Percent Lifetime Remain)",
        [231] = "Остаточный ресурс SSD (SSD Life Left)",
        [232] = "Доступный резерв (Available Reserved Space)",
        [233] = "Индикатор износа NAND (Media Wearout Indicator)",
        [241] = "Всего записано LBA (Total LBAs Written)",
        [242] = "Всего прочитано LBA (Total LBAs Read)",
        [246] = "Всего записано LBA (Total LBAs Written)"
    };

    public static bool LooksLikeJson(string? output)
    {
        if (string.IsNullOrWhiteSpace(output))
        {
            return false;
        }

        return output.TrimStart().StartsWith('{');
    }

    public static bool NeedsSatDeviceTypeRetry(string? stdOut, string? stdErr)
    {
        if (ContainsDetectError(stdOut) || ContainsDetectError(stdErr))
        {
            return true;
        }

        if (!LooksLikeJson(stdOut))
        {
            return false;
        }

        try
        {
            using var doc = JsonDocument.Parse(stdOut!);
            if (doc.RootElement.TryGetProperty("smartctl", out JsonElement smartctl) &&
                smartctl.ValueKind == JsonValueKind.Object &&
                smartctl.TryGetProperty("messages", out JsonElement msgs) &&
                msgs.ValueKind == JsonValueKind.Array)
            {
                foreach (JsonElement msg in msgs.EnumerateArray())
                {
                    if (msg.ValueKind == JsonValueKind.Object &&
                        msg.TryGetProperty("string", out JsonElement textEl) &&
                        textEl.ValueKind == JsonValueKind.String &&
                        ContainsDetectError(textEl.GetString()))
                    {
                        return true;
                    }
                }
            }
        }
        catch (JsonException)
        {
            return false;
        }

        return false;
    }

    public static DiskSmartSummary ParseSummary(string? json)
    {
        if (!LooksLikeJson(json))
        {
            return new DiskSmartSummary(null, DiskHealthState.Unknown, null, "Накопитель или контроллер не вернул данные S.M.A.R.T.");
        }

        try
        {
            using var doc = JsonDocument.Parse(json!);
            JsonElement root = doc.RootElement;
            ParsedSmartCore core = ParseCore(root);
            return new DiskSmartSummary(core.TemperatureCelsius, core.OverallHealth, core.RotationRateRpm, core.SummaryText);
        }
        catch (JsonException)
        {
            return new DiskSmartSummary(null, DiskHealthState.Unknown, null, "Ошибка разбора данных S.M.A.R.T.");
        }
    }

    public static DiskHealthDetailsDto ParseDetails(
        string devicePath,
        string displayName,
        DiskMediaKind mediaKind,
        string? json,
        int? fallbackTemperatureCelsius)
    {
        if (!LooksLikeJson(json))
        {
            return new DiskHealthDetailsDto(
                DevicePath: devicePath,
                DisplayName: displayName,
                MediaKind: mediaKind,
                OverallHealth: DiskHealthState.Unknown,
                SummaryText: "Устройство не вернуло структурированные данные S.M.A.R.T.",
                RequiresSudoForSmart: false,
                SmartSupported: false,
                SmartEnabled: false,
                SmartPassed: null,
                TemperatureCelsius: fallbackTemperatureCelsius,
                PowerOnHours: null,
                PowerCycleCount: null,
                WearRemainingPercent: null,
                EmmcPreEolStatus: null,
                EmmcLifeTimeStatus: null,
                ReallocatedSectors: null,
                PendingSectors: null,
                UncorrectableErrors: null,
                TotalBytesWritten: null,
                ModelFamily: null,
                SerialNumber: null,
                FirmwareVersion: null,
                RotationRateRpm: null,
                InterfaceSpeed: null,
                Attributes: Array.Empty<DiskSmartAttributeDto>(),
                SelfTests: Array.Empty<DiskSmartSelfTestDto>());
        }

        try
        {
            using var doc = JsonDocument.Parse(json!);
            ParsedSmartCore core = ParseCore(doc.RootElement);
            int? temp = core.TemperatureCelsius ?? fallbackTemperatureCelsius;

            return new DiskHealthDetailsDto(
                DevicePath: devicePath,
                DisplayName: displayName,
                MediaKind: mediaKind,
                OverallHealth: core.OverallHealth,
                SummaryText: core.SummaryText,
                RequiresSudoForSmart: false,
                SmartSupported: core.SmartSupported,
                SmartEnabled: core.SmartEnabled,
                SmartPassed: core.SmartPassed,
                TemperatureCelsius: temp,
                PowerOnHours: core.PowerOnHours,
                PowerCycleCount: core.PowerCycleCount,
                WearRemainingPercent: core.WearRemainingPercent,
                EmmcPreEolStatus: null,
                EmmcLifeTimeStatus: null,
                ReallocatedSectors: core.ReallocatedSectors,
                PendingSectors: core.PendingSectors,
                UncorrectableErrors: core.UncorrectableErrors,
                TotalBytesWritten: core.TotalBytesWritten,
                ModelFamily: core.ModelFamily,
                SerialNumber: core.SerialNumber,
                FirmwareVersion: core.FirmwareVersion,
                RotationRateRpm: core.RotationRateRpm,
                InterfaceSpeed: core.InterfaceSpeed,
                Attributes: core.Attributes,
                SelfTests: core.SelfTests,
                ActiveSelfTestStatus: core.ActiveSelfTestStatus,
                ActiveSelfTestRemainingPercent: core.ActiveSelfTestRemainingPercent);
        }
        catch (JsonException)
        {
            return new DiskHealthDetailsDto(
                DevicePath: devicePath,
                DisplayName: displayName,
                MediaKind: mediaKind,
                OverallHealth: DiskHealthState.Unknown,
                SummaryText: "Ошибка разбора JSON-ответа smartctl.",
                RequiresSudoForSmart: false,
                SmartSupported: false,
                SmartEnabled: false,
                SmartPassed: null,
                TemperatureCelsius: fallbackTemperatureCelsius,
                PowerOnHours: null,
                PowerCycleCount: null,
                WearRemainingPercent: null,
                EmmcPreEolStatus: null,
                EmmcLifeTimeStatus: null,
                ReallocatedSectors: null,
                PendingSectors: null,
                UncorrectableErrors: null,
                TotalBytesWritten: null,
                ModelFamily: null,
                SerialNumber: null,
                FirmwareVersion: null,
                RotationRateRpm: null,
                InterfaceSpeed: null,
                Attributes: Array.Empty<DiskSmartAttributeDto>(),
                SelfTests: Array.Empty<DiskSmartSelfTestDto>());
        }
    }

    private static ParsedSmartCore ParseCore(JsonElement root)
    {
        bool smartSupported = true;
        bool smartEnabled = false;

        if (root.TryGetProperty("smart_support", out JsonElement supEl) && supEl.ValueKind == JsonValueKind.Object)
        {
            smartSupported = GetBool(supEl, "available") ?? true;
            smartEnabled = GetBool(supEl, "enabled") ?? false;
        }
        else if (root.TryGetProperty("nvme_smart_health_information_log", out _))
        {
            smartSupported = true;
            smartEnabled = true;
        }

        bool? smartPassed = null;
        if (root.TryGetProperty("smart_status", out JsonElement statusEl) && statusEl.ValueKind == JsonValueKind.Object)
        {
            smartPassed = GetBool(statusEl, "passed");
        }

        string? modelFamily = GetString(root, "model_family");
        string? serialNumber = GetString(root, "serial_number");
        string? firmwareVersion = GetString(root, "firmware_version");
        int? rotationRate = GetInt32(root, "rotation_rate");

        string? interfaceSpeed = null;
        if (root.TryGetProperty("interface_speed", out JsonElement ifSpeedEl) &&
            ifSpeedEl.ValueKind == JsonValueKind.Object &&
            ifSpeedEl.TryGetProperty("current", out JsonElement currSpeedEl) &&
            currSpeedEl.ValueKind == JsonValueKind.Object)
        {
            interfaceSpeed = GetString(currSpeedEl, "string");
        }

        long? powerOnHours = null;
        if (root.TryGetProperty("power_on_time", out JsonElement potEl) && potEl.ValueKind == JsonValueKind.Object)
        {
            powerOnHours = GetInt64(potEl, "hours");
        }

        long? powerCycleCount = GetInt64(root, "power_cycle_count");

        int? temperature = null;
        if (root.TryGetProperty("temperature", out JsonElement tempEl) && tempEl.ValueKind == JsonValueKind.Object)
        {
            int? curTemp = GetInt32(tempEl, "current");
            if (curTemp is >= 1 and <= 115)
            {
                temperature = curTemp;
            }
        }

        long? logicalBlockSize = GetInt64(root, "logical_block_size");
        if (logicalBlockSize is not > 0)
        {
            logicalBlockSize = 512L;
        }

        var attributes = new List<DiskSmartAttributeDto>();
        long? reallocated = null;
        long? pending = null;
        long? uncorrectable = null;
        long? ataOfflineUncorrectable = null;
        long? ataReportedUncorrectable = null;
        long? totalWritten = null;
        int? wearRemaining = null;
        int? primaryWearRemaining = null;
        int? secondaryWearRemaining = null;
        bool anyNowFailed = false;
        bool anyThresholdBreached = false;
        var criticalReasons = new List<string>();
        var warningReasons = new List<string>();

        if (smartPassed == false)
        {
            criticalReasons.Add("самопроверка S.M.A.R.T. не пройдена (FAILED)");
        }

        if (root.TryGetProperty("nvme_smart_health_information_log", out JsonElement nvmeEl) &&
            nvmeEl.ValueKind == JsonValueKind.Object)
        {
            int? nvmeTemp = GetInt32(nvmeEl, "temperature");
            if (!temperature.HasValue && nvmeTemp is >= 1 and <= 115)
            {
                temperature = nvmeTemp;
            }

            powerOnHours ??= GetInt64(nvmeEl, "power_on_hours");
            powerCycleCount ??= GetInt64(nvmeEl, "power_cycles");

            int? pctUsed = GetInt32(nvmeEl, "percentage_used");
            if (pctUsed.HasValue)
            {
                wearRemaining = Math.Clamp(100 - pctUsed.Value, 0, 100);
            }

            long? dataUnitsWritten = GetInt64(nvmeEl, "data_units_written");
            if (dataUnitsWritten.HasValue)
            {
                totalWritten = dataUnitsWritten.Value * 512_000L;
            }

            long? mediaErrors = GetInt64(nvmeEl, "media_errors");
            if (mediaErrors.HasValue)
            {
                uncorrectable = mediaErrors.Value;
            }

            AppendNvmeAttributes(nvmeEl, attributes);
            long? nvmeCritWarn = GetInt64(nvmeEl, "critical_warning");
            if (nvmeCritWarn is > 0)
            {
                anyNowFailed = true;
                criticalReasons.Add($"критический флаг контроллера NVMe (0x{nvmeCritWarn.Value:X})");
            }
        }

        if (root.TryGetProperty("ata_smart_attributes", out JsonElement ataEl) &&
            ataEl.ValueKind == JsonValueKind.Object &&
            ataEl.TryGetProperty("table", out JsonElement tableEl) &&
            tableEl.ValueKind == JsonValueKind.Array)
        {
            foreach (JsonElement row in tableEl.EnumerateArray())
            {
                if (row.ValueKind != JsonValueKind.Object)
                {
                    continue;
                }

                int id = GetInt32(row, "id") ?? 0;
                string name = GetString(row, "name") ?? $"Attribute_{id}";
                int value = GetInt32(row, "value") ?? 0;
                int worst = GetInt32(row, "worst") ?? 0;
                int thresh = GetInt32(row, "thresh") ?? 0;
                string? whenFailed = GetString(row, "when_failed");

                long rawVal = 0;
                string rawText = "0";
                if (row.TryGetProperty("raw", out JsonElement rawEl) && rawEl.ValueKind == JsonValueKind.Object)
                {
                    rawVal = GetInt64(rawEl, "value") ?? 0;
                    rawText = GetString(rawEl, "string") ?? rawVal.ToString(CultureInfo.InvariantCulture);
                }

                bool preFail = false;
                if (row.TryGetProperty("flags", out JsonElement flagsEl) && flagsEl.ValueKind == JsonValueKind.Object)
                {
                    preFail = GetBool(flagsEl, "prefailure") ?? false;
                }

                bool failedNow = !string.IsNullOrWhiteSpace(whenFailed) &&
                                 whenFailed.Equals("now", StringComparison.OrdinalIgnoreCase);
                bool failedEver = !string.IsNullOrWhiteSpace(whenFailed) &&
                                  !whenFailed.Equals("never", StringComparison.OrdinalIgnoreCase);
                bool thresholdBreached = thresh > 0 && value > 0 && value <= thresh;
                bool criticalCounter = id is 5 or 187 or 197 or 198 && rawVal > 0;
                string humanName = ResolveAtaAttributeHumanName(id, name);

                if (failedNow)
                {
                    anyNowFailed = true;
                    criticalReasons.Add($"атрибут #{id} ({humanName}): значение {value} ≤ порога {thresh}");
                }

                if (thresholdBreached || failedEver)
                {
                    anyThresholdBreached = true;
                    if (!failedNow)
                    {
                        warningReasons.Add(thresholdBreached
                            ? $"атрибут #{id} ({humanName}) достиг порога ({value} ≤ {thresh})"
                            : $"атрибут #{id} ({humanName}) превышал порог в прошлом ({whenFailed})");
                    }
                }

                bool isProblematic = failedEver || thresholdBreached || criticalCounter;

                attributes.Add(new DiskSmartAttributeDto(
                    Id: id,
                    Name: name,
                    HumanName: humanName,
                    Value: value,
                    Worst: worst,
                    Threshold: thresh,
                    RawText: rawText,
                    RawValue: rawVal,
                    PreFailure: preFail,
                    IsProblematic: isProblematic));

                switch (id)
                {
                    case 5:
                        reallocated = rawVal;
                        break;
                    case 197:
                        pending = rawVal;
                        break;
                    case 198:
                        ataOfflineUncorrectable = rawVal;
                        break;
                    case 187:
                        ataReportedUncorrectable = rawVal;
                        break;
                    case 231:
                        if (!primaryWearRemaining.HasValue &&
                            value is >= 0 and <= 100 &&
                            !(value == 0 && worst == 0 && thresh == 0))
                        {
                            primaryWearRemaining = value;
                        }

                        break;
                    case 202:
                        if (!primaryWearRemaining.HasValue)
                        {
                            bool dummyZero = value == 0 && worst == 0 && thresh == 0;
                            if (name.Contains("Remain", StringComparison.OrdinalIgnoreCase))
                            {
                                if (value is >= 0 and <= 100 && !dummyZero)
                                {
                                    primaryWearRemaining = value;
                                }
                            }
                            else if (name.Contains("Used", StringComparison.OrdinalIgnoreCase))
                            {
                                if (value is > 0 and <= 100)
                                {
                                    primaryWearRemaining = value;
                                }
                                else if (rawVal is >= 0 and <= 100)
                                {
                                    primaryWearRemaining = Math.Clamp(100 - (int)rawVal, 0, 100);
                                }
                            }
                            else if (value is > 0 and <= 100 || (thresh > 0 && value is >= 0 and <= 100))
                            {
                                primaryWearRemaining = value;
                            }
                        }

                        break;
                    case 233:
                        if (!secondaryWearRemaining.HasValue &&
                            !name.Contains("SandForce", StringComparison.OrdinalIgnoreCase) &&
                            !name.Contains("Unknown", StringComparison.OrdinalIgnoreCase) &&
                            value is >= 0 and <= 100 &&
                            !(value == 0 && worst == 0 && thresh == 0))
                        {
                            secondaryWearRemaining = value;
                        }

                        break;
                    case 177:
                        if (!secondaryWearRemaining.HasValue &&
                            name.Contains("Wear_Leveling", StringComparison.OrdinalIgnoreCase) &&
                            !name.Contains("Delta", StringComparison.OrdinalIgnoreCase) &&
                            value is >= 0 and <= 100 &&
                            !(value == 0 && worst == 0 && thresh == 0))
                        {
                            secondaryWearRemaining = value;
                        }

                        break;
                    case 241:
                        if (!totalWritten.HasValue && rawVal > 0)
                        {
                            long multiplier = name.Contains("GiB", StringComparison.OrdinalIgnoreCase) ||
                                              name.Contains("GB", StringComparison.OrdinalIgnoreCase)
                                ? 1_073_741_824L
                                : name.Contains("32MiB", StringComparison.OrdinalIgnoreCase)
                                    ? 33_554_432L
                                    : name.Contains("MiB", StringComparison.OrdinalIgnoreCase) ||
                                      name.Contains("MB", StringComparison.OrdinalIgnoreCase)
                                        ? 1_048_576L
                                        : logicalBlockSize.Value;
                            totalWritten = SafeMultiply(rawVal, multiplier);
                        }

                        break;
                    case 246:
                        if (!totalWritten.HasValue &&
                            rawVal > 0 &&
                            name.Contains("LBA", StringComparison.OrdinalIgnoreCase) &&
                            name.Contains("Written", StringComparison.OrdinalIgnoreCase))
                        {
                            totalWritten = SafeMultiply(rawVal, logicalBlockSize.Value);
                        }

                        break;
                    case 194 or 190:
                        if (!temperature.HasValue && rawVal > 0)
                        {
                            int celsius = (int)(rawVal & 0xFF);
                            if (celsius is >= 1 and <= 115)
                            {
                                temperature = celsius;
                            }
                        }

                        break;
                }
            }
        }

        wearRemaining ??= primaryWearRemaining ?? secondaryWearRemaining;

        if (!uncorrectable.HasValue && (ataOfflineUncorrectable.HasValue || ataReportedUncorrectable.HasValue))
        {
            uncorrectable = Math.Max(ataOfflineUncorrectable ?? 0, ataReportedUncorrectable ?? 0);
        }

        if (wearRemaining == 0)
        {
            criticalReasons.Add("исчерпан расчётный ресурс SSD (остаток 0%)");
        }
        else if (wearRemaining is > 0 and <= 10)
        {
            warningReasons.Add($"низкий остаточный ресурс SSD ({wearRemaining}%)");
        }

        if (uncorrectable is > 10)
        {
            criticalReasons.Add($"неисправимые ошибки секторов ({uncorrectable})");
        }
        else if (uncorrectable is > 0)
        {
            warningReasons.Add($"неисправимые ошибки секторов ({uncorrectable})");
        }

        if (reallocated is > 0)
        {
            warningReasons.Add($"переназначенные секторы ({reallocated})");
        }

        if (pending is > 0)
        {
            warningReasons.Add($"нестабильные секторы ({pending})");
        }

        if (temperature is >= 70)
        {
            warningReasons.Add($"повышенная температура ({temperature} °C)");
        }

        var selfTests = ParseSelfTests(root);
        (string? activeSelfTestStatus, int? activeSelfTestRemaining) = ParseActiveSelfTest(root);

        DiskSmartSelfTestDto? latestSelfTest = selfTests.FirstOrDefault();
        bool latestSelfTestFailed = latestSelfTest is not null &&
                                    (latestSelfTest.Passed == false ||
                                     latestSelfTest.Status.Contains("failure", StringComparison.OrdinalIgnoreCase) ||
                                     latestSelfTest.Status.Contains("failed", StringComparison.OrdinalIgnoreCase));
        if (latestSelfTestFailed)
        {
            string testReason = latestSelfTest!.LbaOfFirstError is { } errLba
                ? $"последний тест S.M.A.R.T. ({latestSelfTest.Type}) завершился с ошибкой ({latestSelfTest.Status}, LBA {errLba})"
                : $"последний тест S.M.A.R.T. ({latestSelfTest.Type}) завершился с ошибкой ({latestSelfTest.Status})";
            warningReasons.Add(testReason);
        }

        DiskHealthState overall;
        string summaryText;

        if (!smartSupported)
        {
            overall = DiskHealthState.NotSupported;
            summaryText = "Устройство не поддерживает стандартный S.M.A.R.T.-мониторинг.";
        }
        else if (smartPassed == false || anyNowFailed || wearRemaining == 0 || uncorrectable > 10)
        {
            overall = DiskHealthState.Critical;
            summaryText = criticalReasons.Count > 0
                ? $"Критично: {string.Join("; ", criticalReasons)}."
                : "Критическое состояние: зафиксированы критические ошибки или исчерпан ресурс носителя.";
        }
        else if (anyThresholdBreached ||
                 reallocated > 0 ||
                 pending > 0 ||
                 uncorrectable > 0 ||
                 wearRemaining <= 10 ||
                 temperature >= 70 ||
                 latestSelfTestFailed)
        {
            overall = DiskHealthState.Warning;
            summaryText = warningReasons.Count > 0
                ? $"Предупреждение: {string.Join("; ", warningReasons)}."
                : "Обнаружены предупреждения (нестабильные/переназначенные секторы, износ или повышенная температура).";
        }
        else if (smartPassed == true)
        {
            overall = DiskHealthState.Healthy;
            summaryText = "S.M.A.R.T. в норме, отклонений не обнаружено.";
        }
        else
        {
            overall = DiskHealthState.Unknown;
            summaryText = "Данные S.M.A.R.T. получены частично, общий статус не определён.";
        }

        return new ParsedSmartCore(
            SmartSupported: smartSupported,
            SmartEnabled: smartEnabled,
            SmartPassed: smartPassed,
            TemperatureCelsius: temperature,
            PowerOnHours: powerOnHours,
            PowerCycleCount: powerCycleCount,
            WearRemainingPercent: wearRemaining,
            ReallocatedSectors: reallocated,
            PendingSectors: pending,
            UncorrectableErrors: uncorrectable,
            TotalBytesWritten: totalWritten,
            ModelFamily: modelFamily,
            SerialNumber: serialNumber,
            FirmwareVersion: firmwareVersion,
            RotationRateRpm: rotationRate,
            InterfaceSpeed: interfaceSpeed,
            OverallHealth: overall,
            SummaryText: summaryText,
            Attributes: attributes,
            SelfTests: selfTests,
            ActiveSelfTestStatus: activeSelfTestStatus,
            ActiveSelfTestRemainingPercent: activeSelfTestRemaining);
    }

    private static void AppendNvmeAttributes(JsonElement nvmeEl, List<DiskSmartAttributeDto> attributes)
    {
        void AddNvme(int id, string name, string humanName, string propName, bool problematicWhenPositive = false)
        {
            long? val = GetInt64(nvmeEl, propName);
            if (!val.HasValue)
            {
                return;
            }

            attributes.Add(new DiskSmartAttributeDto(
                Id: id,
                Name: name,
                HumanName: humanName,
                Value: 100,
                Worst: 100,
                Threshold: 0,
                RawText: val.Value.ToString(CultureInfo.InvariantCulture),
                RawValue: val.Value,
                PreFailure: problematicWhenPositive,
                IsProblematic: problematicWhenPositive && val.Value > 0));
        }

        AddNvme(1, "critical_warning", "Критические предупреждения контроллера", "critical_warning", problematicWhenPositive: true);
        AddNvme(2, "temperature", "Температура (°C)", "temperature");
        AddNvme(3, "available_spare", "Доступный резерв (%)", "available_spare");
        AddNvme(5, "percentage_used", "Износ ресурса (%)", "percentage_used");
        AddNvme(6, "data_units_read", "Прочитано блоков (×512 КБ)", "data_units_read");
        AddNvme(7, "data_units_written", "Записано блоков (×512 КБ)", "data_units_written");
        AddNvme(12, "power_cycles", "Циклы питания", "power_cycles");
        AddNvme(13, "power_on_hours", "Время наработки (ч)", "power_on_hours");
        AddNvme(14, "unsafe_shutdowns", "Некорректные отключения", "unsafe_shutdowns");
        AddNvme(15, "media_errors", "Ошибки носителя и ECC", "media_errors", problematicWhenPositive: true);
    }

    private static IReadOnlyList<DiskSmartSelfTestDto> ParseSelfTests(JsonElement root)
    {
        var list = new List<DiskSmartSelfTestDto>();

        if (root.TryGetProperty("ata_smart_self_test_log", out JsonElement ataLog) &&
            ataLog.ValueKind == JsonValueKind.Object &&
            ataLog.TryGetProperty("standard", out JsonElement stdEl) &&
            stdEl.ValueKind == JsonValueKind.Object &&
            stdEl.TryGetProperty("table", out JsonElement tableEl) &&
            tableEl.ValueKind == JsonValueKind.Array)
        {
            int idx = 1;
            foreach (JsonElement row in tableEl.EnumerateArray())
            {
                if (row.ValueKind != JsonValueKind.Object)
                {
                    continue;
                }

                string type = row.TryGetProperty("type", out JsonElement typeEl) && typeEl.ValueKind == JsonValueKind.Object
                    ? (GetString(typeEl, "string") ?? "Unknown")
                    : "Unknown";

                string status = "Unknown";
                int remPct = 0;
                bool? passed = null;
                if (row.TryGetProperty("status", out JsonElement statusEl) && statusEl.ValueKind == JsonValueKind.Object)
                {
                    status = GetString(statusEl, "string") ?? "Unknown";
                    remPct = GetInt32(statusEl, "remaining_percent") ?? 0;
                    passed = GetBool(statusEl, "passed");
                }

                long hours = GetInt64(row, "lifetime_hours") ?? 0;
                long? lba = GetInt64(row, "lba");
                list.Add(new DiskSmartSelfTestDto(idx++, type, status, remPct, hours, passed, lba));
            }
        }
        else if (root.TryGetProperty("nvme_self_test_log", out JsonElement nvmeLog) &&
                 nvmeLog.ValueKind == JsonValueKind.Object &&
                 nvmeLog.TryGetProperty("table", out JsonElement nvmeTable) &&
                 nvmeTable.ValueKind == JsonValueKind.Array)
        {
            int idx = 1;
            foreach (JsonElement row in nvmeTable.EnumerateArray())
            {
                if (row.ValueKind != JsonValueKind.Object)
                {
                    continue;
                }

                string type = row.TryGetProperty("self_test_code", out JsonElement codeEl) && codeEl.ValueKind == JsonValueKind.Object
                    ? (GetString(codeEl, "string") ?? "NVMe Self-Test")
                    : "NVMe Self-Test";

                string status = "Unknown";
                bool? passed = null;
                if (row.TryGetProperty("self_test_result", out JsonElement resEl) && resEl.ValueKind == JsonValueKind.Object)
                {
                    status = GetString(resEl, "string") ?? "Unknown";
                    int? resVal = GetInt32(resEl, "value");
                    passed = resVal switch
                    {
                        0 => true,
                        >= 3 => false,
                        _ => null
                    };
                }

                long hours = GetInt64(row, "power_on_hours") ?? 0;
                long? lba = GetInt64(row, "failing_lba");
                list.Add(new DiskSmartSelfTestDto(idx++, type, status, 0, hours, passed, lba));
            }
        }

        return list;
    }

    private static (string? Status, int? RemainingPercent) ParseActiveSelfTest(JsonElement root)
    {
        if (root.TryGetProperty("ata_smart_data", out JsonElement ataData) &&
            ataData.ValueKind == JsonValueKind.Object &&
            ataData.TryGetProperty("self_test", out JsonElement selfTestEl) &&
            selfTestEl.ValueKind == JsonValueKind.Object &&
            selfTestEl.TryGetProperty("status", out JsonElement statusEl) &&
            statusEl.ValueKind == JsonValueKind.Object)
        {
            int? statusVal = GetInt32(statusEl, "value");
            string? statusStr = GetString(statusEl, "string");
            int? remPct = GetInt32(statusEl, "remaining_percent");

            bool inProgress = (statusVal is >= 240 and <= 255) ||
                              (!string.IsNullOrWhiteSpace(statusStr) &&
                               statusStr.Contains("in progress", StringComparison.OrdinalIgnoreCase));
            if (inProgress)
            {
                return (string.IsNullOrWhiteSpace(statusStr) ? "Self-test routine in progress" : statusStr, remPct);
            }
        }

        if (root.TryGetProperty("nvme_self_test_log", out JsonElement nvmeLog) &&
            nvmeLog.ValueKind == JsonValueKind.Object &&
            nvmeLog.TryGetProperty("current_self_test_operation", out JsonElement curOp) &&
            curOp.ValueKind == JsonValueKind.Object)
        {
            int? opVal = GetInt32(curOp, "value");
            string? opStr = GetString(curOp, "string");
            if (opVal is > 0 &&
                (string.IsNullOrWhiteSpace(opStr) || !opStr.Contains("No self-test", StringComparison.OrdinalIgnoreCase)))
            {
                int? remPct = null;
                if (nvmeLog.TryGetProperty("current_self_test_completion_percent", out JsonElement compEl) &&
                    compEl.ValueKind == JsonValueKind.Number &&
                    compEl.TryGetInt32(out int compPct))
                {
                    remPct = Math.Clamp(100 - compPct, 0, 100);
                }

                return (string.IsNullOrWhiteSpace(opStr) ? "NVMe self-test in progress" : opStr, remPct);
            }
        }

        return (null, null);
    }

    private static string ResolveAtaAttributeHumanName(int id, string name)
    {
        if (id == 177 && name.Contains("Delta", StringComparison.OrdinalIgnoreCase))
        {
            return "Разброс износа ячеек (Wear Range Delta)";
        }

        if (id == 233 && name.Contains("SandForce", StringComparison.OrdinalIgnoreCase))
        {
            return "Служебный атрибут SandForce (SandForce Internal)";
        }

        if (id == 241 && name.Contains("GiB", StringComparison.OrdinalIgnoreCase))
        {
            return "Всего записано, ГиБ (Lifetime Writes GiB)";
        }

        if (id == 241 && name.Contains("32MiB", StringComparison.OrdinalIgnoreCase))
        {
            return "Всего записано, ×32 МиБ (Host Writes 32MiB)";
        }

        if (id == 202 && name.Contains("Used", StringComparison.OrdinalIgnoreCase))
        {
            return "Износ ресурса SSD (Percent Lifetime Used)";
        }

        return AtaAttributeRussianNames.TryGetValue(id, out string? ruName)
            ? ruName
            : name;
    }

    private static long? SafeMultiply(long a, long b)
    {
        if (a <= 0 || b <= 0)
        {
            return null;
        }

        try
        {
            return checked(a * b);
        }
        catch (OverflowException)
        {
            return null;
        }
    }

    private static bool ContainsDetectError(string? text)
    {
        if (string.IsNullOrWhiteSpace(text))
        {
            return false;
        }

        return text.Contains("Unable to detect device type", StringComparison.OrdinalIgnoreCase) ||
               text.Contains("Unknown USB bridge", StringComparison.OrdinalIgnoreCase);
    }

    private static string? GetString(JsonElement el, string prop)
    {
        if (!el.TryGetProperty(prop, out JsonElement val))
        {
            return null;
        }

        return val.ValueKind == JsonValueKind.String ? val.GetString() : null;
    }

    private static int? GetInt32(JsonElement el, string prop)
    {
        if (!el.TryGetProperty(prop, out JsonElement val))
        {
            return null;
        }

        return val.ValueKind == JsonValueKind.Number && val.TryGetInt32(out int num) ? num : null;
    }

    private static long? GetInt64(JsonElement el, string prop)
    {
        if (!el.TryGetProperty(prop, out JsonElement val))
        {
            return null;
        }

        return val.ValueKind == JsonValueKind.Number && val.TryGetInt64(out long num) ? num : null;
    }

    private static bool? GetBool(JsonElement el, string prop)
    {
        if (!el.TryGetProperty(prop, out JsonElement val))
        {
            return null;
        }

        return val.ValueKind switch
        {
            JsonValueKind.True => true,
            JsonValueKind.False => false,
            _ => null
        };
    }

    private sealed record ParsedSmartCore(
        bool SmartSupported,
        bool SmartEnabled,
        bool? SmartPassed,
        int? TemperatureCelsius,
        long? PowerOnHours,
        long? PowerCycleCount,
        int? WearRemainingPercent,
        long? ReallocatedSectors,
        long? PendingSectors,
        long? UncorrectableErrors,
        long? TotalBytesWritten,
        string? ModelFamily,
        string? SerialNumber,
        string? FirmwareVersion,
        int? RotationRateRpm,
        string? InterfaceSpeed,
        DiskHealthState OverallHealth,
        string SummaryText,
        IReadOnlyList<DiskSmartAttributeDto> Attributes,
        IReadOnlyList<DiskSmartSelfTestDto> SelfTests,
        string? ActiveSelfTestStatus,
        int? ActiveSelfTestRemainingPercent);
}
