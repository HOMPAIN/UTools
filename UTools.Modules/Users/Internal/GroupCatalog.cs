namespace UTools.Modules.Users.Internal;

internal static class GroupCatalog
{
    private static readonly Dictionary<string, (GroupCategory Category, string Description)> KnownGroups =
        new(StringComparer.Ordinal)
        {
            // Privilege
            ["sudo"] = (GroupCategory.Privilege, "Административные права (выполнение команд через sudo)"),
            ["wheel"] = (GroupCategory.Privilege, "Административные права (группа sudo в части дистрибутивов)"),
            ["root"] = (GroupCategory.Privilege, "Системная группа суперпользователя root"),
            ["adm"] = (GroupCategory.Privilege, "Чтение системных журналов (/var/log)"),
            ["systemd-journal"] = (GroupCategory.Privilege, "Чтение журналов systemd (journalctl)"),
            ["shadow"] = (GroupCategory.Privilege, "Чтение файла хешей паролей /etc/shadow"),
            ["docker"] = (GroupCategory.Privilege, "Управление контейнерами Docker (эквивалент прав root)"),
            ["lxd"] = (GroupCategory.Privilege, "Управление контейнерами и ВМ LXD"),
            ["incus-admin"] = (GroupCategory.Privilege, "Управление контейнерами и ВМ Incus"),
            ["libvirt"] = (GroupCategory.Privilege, "Управление виртуальными машинами libvirt/QEMU"),
            ["staff"] = (GroupCategory.Privilege, "Право записи в /usr/local без полных прав root"),

            // HardwareAndDevices
            ["dialout"] = (GroupCategory.HardwareAndDevices, "Доступ к последовательным портам (UART, USB-Serial, модемы)"),
            ["gpio"] = (GroupCategory.HardwareAndDevices, "Доступ к линиям ввода-вывода GPIO"),
            ["i2c"] = (GroupCategory.HardwareAndDevices, "Доступ к шине I2C (/dev/i2c-*)"),
            ["spi"] = (GroupCategory.HardwareAndDevices, "Доступ к шине SPI (/dev/spidev*)"),
            ["video"] = (GroupCategory.HardwareAndDevices, "Доступ к видеоустройствам, камерам и GPU"),
            ["audio"] = (GroupCategory.HardwareAndDevices, "Доступ к звуковым устройствам"),
            ["plugdev"] = (GroupCategory.HardwareAndDevices, "Доступ к подключаемым USB- и внешним устройствам"),
            ["render"] = (GroupCategory.HardwareAndDevices, "Доступ к аппаратному рендерингу GPU (/dev/dri/render*)"),
            ["input"] = (GroupCategory.HardwareAndDevices, "Доступ к устройствам ввода (/dev/input)"),
            ["kvm"] = (GroupCategory.HardwareAndDevices, "Доступ к аппаратной виртуализации KVM (/dev/kvm)"),
            ["netdev"] = (GroupCategory.HardwareAndDevices, "Управление сетевыми интерфейсами и NetworkManager"),
            ["bluetooth"] = (GroupCategory.HardwareAndDevices, "Управление Bluetooth-адаптерами и устройствами"),
            ["tty"] = (GroupCategory.HardwareAndDevices, "Доступ к терминальным устройствам"),
            ["lp"] = (GroupCategory.HardwareAndDevices, "Доступ к устройствам печати"),
            ["lpadmin"] = (GroupCategory.HardwareAndDevices, "Управление очередями печати и принтерами CUPS"),
            ["disk"] = (GroupCategory.HardwareAndDevices, "Прямой доступ к блочным устройствам (высокий риск)"),
            ["cdrom"] = (GroupCategory.HardwareAndDevices, "Доступ к оптическим приводам"),
            ["floppy"] = (GroupCategory.HardwareAndDevices, "Доступ к дисководам"),
            ["tape"] = (GroupCategory.HardwareAndDevices, "Доступ к ленточным накопителям"),

            // SystemAndOther
            ["users"] = (GroupCategory.SystemAndOther, "Базовая общая группа обычных пользователей"),
            ["www-data"] = (GroupCategory.SystemAndOther, "Группа веб-сервера (Nginx/Apache)"),
            ["nogroup"] = (GroupCategory.SystemAndOther, "Непривилегированная изолированная системная группа"),
            ["nobody"] = (GroupCategory.SystemAndOther, "Непривилегированная изолированная системная группа"),
            ["_ssh"] = (GroupCategory.SystemAndOther, "Системная группа SSH-клиента/демона"),
            ["ssh"] = (GroupCategory.SystemAndOther, "Системная группа SSH-клиента/демона")
        };

    private static readonly HashSet<string> ProtectedSystemGroups =
        new(StringComparer.Ordinal)
        {
            "root",
            "sudo",
            "wheel",
            "shadow",
            "nogroup"
        };

    public static (GroupCategory Category, string? Description) Describe(string groupName)
    {
        if (KnownGroups.TryGetValue(groupName, out var info))
        {
            return info;
        }

        return (GroupCategory.SystemAndOther, null);
    }

    public static bool IsProtectedSystemGroup(string groupName)
    {
        return ProtectedSystemGroups.Contains(groupName);
    }
}
