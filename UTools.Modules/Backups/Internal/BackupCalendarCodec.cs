using System.Globalization;
using System.Text.RegularExpressions;

namespace UTools.Modules.Backups.Internal;

internal static partial class BackupCalendarCodec
{
    private static readonly DayOfWeek[] OrderedDays =
    [
        DayOfWeek.Monday,
        DayOfWeek.Tuesday,
        DayOfWeek.Wednesday,
        DayOfWeek.Thursday,
        DayOfWeek.Friday,
        DayOfWeek.Saturday,
        DayOfWeek.Sunday
    ];

    [GeneratedRegex(@"\A[A-Za-z0-9*:,./_ -]{1,80}\z", RegexOptions.CultureInvariant)]
    private static partial Regex CustomCalendarRegex();

    [GeneratedRegex(@"\A(?:(?:Mon|Tue|Wed|Thu|Fri|Sat|Sun)\s+)?(\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2})(?:\s+([A-Za-z0-9_+-/:]+))?\z", RegexOptions.CultureInvariant)]
    private static partial Regex SystemdTimestampRegex();

    public static bool BuildOnCalendar(
        BackupScheduleFrequency frequency,
        string timeOfDay,
        IReadOnlyList<DayOfWeek>? daysOfWeek,
        int? dayOfMonth,
        string? customCalendarSpec,
        out string onCalendar,
        out string? error)
    {
        if (frequency == BackupScheduleFrequency.CustomOnCalendar)
        {
            if (string.IsNullOrWhiteSpace(customCalendarSpec))
            {
                onCalendar = string.Empty;
                error = "Для произвольного расписания укажите выражение systemd OnCalendar.";
                return false;
            }

            string trimmedSpec = customCalendarSpec.Trim();
            if (!CustomCalendarRegex().IsMatch(trimmedSpec))
            {
                onCalendar = string.Empty;
                error = "Выражение OnCalendar содержит недопустимые символы или превышает 80 символов.";
                return false;
            }

            onCalendar = trimmedSpec;
            error = null;
            return true;
        }

        if (!TryParseTimeOfDay(timeOfDay, out TimeOnly parsedTime, out error))
        {
            onCalendar = string.Empty;
            return false;
        }

        string timePart = $"{parsedTime.Hour:D2}:{parsedTime.Minute:D2}:00";

        switch (frequency)
        {
            case BackupScheduleFrequency.Daily:
                onCalendar = $"*-*-* {timePart}";
                error = null;
                return true;

            case BackupScheduleFrequency.Weekly:
            {
                if (daysOfWeek is null || daysOfWeek.Count == 0)
                {
                    onCalendar = string.Empty;
                    error = "Для еженедельного расписания выберите хотя бы один день недели.";
                    return false;
                }

                var selected = new HashSet<DayOfWeek>(daysOfWeek);
                var names = new List<string>(7);
                foreach (DayOfWeek day in OrderedDays)
                {
                    if (selected.Contains(day))
                    {
                        names.Add(ToSystemdDayName(day));
                    }
                }

                if (names.Count == 0)
                {
                    onCalendar = string.Empty;
                    error = "Для еженедельного расписания выберите хотя бы один корректный день недели.";
                    return false;
                }

                onCalendar = $"{string.Join(',', names)} *-*-* {timePart}";
                error = null;
                return true;
            }

            case BackupScheduleFrequency.Monthly:
            {
                if (!dayOfMonth.HasValue || dayOfMonth.Value < 1 || dayOfMonth.Value > 28)
                {
                    onCalendar = string.Empty;
                    error = "Для ежемесячного расписания укажите число месяца от 1 до 28.";
                    return false;
                }

                onCalendar = $"*-*-{dayOfMonth.Value:D2} {timePart}";
                error = null;
                return true;
            }

            default:
                onCalendar = string.Empty;
                error = $"Неизвестный тип периодичности: {frequency}.";
                return false;
        }
    }

    public static DateTimeOffset? TryParseSystemdTimestamp(string? raw)
    {
        if (string.IsNullOrWhiteSpace(raw))
        {
            return null;
        }

        string trimmed = raw.Trim();
        if (trimmed.Equals("n/a", StringComparison.OrdinalIgnoreCase) ||
            trimmed.Equals("-", StringComparison.Ordinal))
        {
            return null;
        }

        Match match = SystemdTimestampRegex().Match(trimmed);
        if (match.Success)
        {
            string dateTimePart = match.Groups[1].Value;
            string tzPart = match.Groups[2].Success ? match.Groups[2].Value.Trim() : string.Empty;

            if (DateTime.TryParseExact(
                    dateTimePart,
                    "yyyy-MM-dd HH:mm:ss",
                    CultureInfo.InvariantCulture,
                    DateTimeStyles.None,
                    out DateTime dt))
            {
                if (string.IsNullOrEmpty(tzPart) ||
                    tzPart.Equals("UTC", StringComparison.OrdinalIgnoreCase) ||
                    tzPart.Equals("GMT", StringComparison.OrdinalIgnoreCase) ||
                    tzPart.Equals("Z", StringComparison.OrdinalIgnoreCase))
                {
                    return new DateTimeOffset(DateTime.SpecifyKind(dt, DateTimeKind.Utc));
                }

                if (DateTimeOffset.TryParse(
                        $"{dateTimePart} {tzPart}",
                        CultureInfo.InvariantCulture,
                        DateTimeStyles.AllowWhiteSpaces,
                        out DateTimeOffset dtoWithTz))
                {
                    return dtoWithTz.ToUniversalTime();
                }

                return new DateTimeOffset(DateTime.SpecifyKind(dt, DateTimeKind.Local)).ToUniversalTime();
            }
        }

        if (DateTimeOffset.TryParse(
                trimmed,
                CultureInfo.InvariantCulture,
                DateTimeStyles.AllowWhiteSpaces | DateTimeStyles.AssumeUniversal,
                out DateTimeOffset fallback))
        {
            return fallback.ToUniversalTime();
        }

        return null;
    }

    private static bool TryParseTimeOfDay(string? timeOfDay, out TimeOnly time, out string? error)
    {
        if (string.IsNullOrWhiteSpace(timeOfDay))
        {
            time = default;
            error = "Укажите время запуска в формате ЧЧ:ММ (например, 03:00).";
            return false;
        }

        string trimmed = timeOfDay.Trim();
        if (TimeOnly.TryParseExact(trimmed, "HH:mm", CultureInfo.InvariantCulture, DateTimeStyles.None, out time) ||
            TimeOnly.TryParseExact(trimmed, "H:mm", CultureInfo.InvariantCulture, DateTimeStyles.None, out time))
        {
            error = null;
            return true;
        }

        time = default;
        error = $"Некорректное время запуска '{trimmed}'. Используйте 24-часовой формат ЧЧ:ММ (00:00–23:59).";
        return false;
    }

    private static string ToSystemdDayName(DayOfWeek day) => day switch
    {
        DayOfWeek.Monday => "Mon",
        DayOfWeek.Tuesday => "Tue",
        DayOfWeek.Wednesday => "Wed",
        DayOfWeek.Thursday => "Thu",
        DayOfWeek.Friday => "Fri",
        DayOfWeek.Saturday => "Sat",
        DayOfWeek.Sunday => "Sun",
        _ => throw new ArgumentOutOfRangeException(nameof(day))
    };
}
