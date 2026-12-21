using System.Text.Json;
using System.Text.Json.Serialization;

namespace UTools.Modules.Backups.Internal;

internal static class BackupJson
{
    public static readonly JsonSerializerOptions Options = new(JsonSerializerDefaults.Web)
    {
        WriteIndented = true,
        Converters = { new JsonStringEnumConverter() }
    };
}
