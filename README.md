<p align="center">
  <img src="UTools.Web/wwwroot/icon.png" alt="UTools" width="96" height="96" />
</p>

<h1 align="center">UTools</h1>

<p align="center">
  Веб-интерфейс и CLI-набор пользовательских утилит для администрирования Linux на базе <strong>.NET 10</strong> и <strong>ASP.NET Core Blazor Server</strong> (<code>MudBlazor</code>).
</p>

---

## Возможности

UTools объединяет повседневные задачи администрирования Linux-серверов и одноплатных ПК в едином веб-интерфейсе с поддержкой CLI:

1. **О системе (`/about`)** — стартовый read-only экран с основной информацией о системе и оборудовании (хост, плата/устройство, виртуализация, ОС, ядро, uptime, процессор с кластерами ARM big.LITTLE и температурой, ОЗУ и Swap/ZRAM, системный раздел `/`, графика и сетевая сводка) и живым автообновлением.
2. **Пользователи и группы (`/users`)** — просмотр, создание, редактирование и удаление учётных записей и групп, управление блокировками, SSH-ключами и активными сессиями.
3. **Пакеты и автообновления APT/dpkg (`/packages`)** — статус пакетов и обновлений, поиск и установка/удаление пакетов, работа с локальными `.deb`, репозиториями (`.list` и DEB822 `.sources`), историей операций и `unattended-upgrades`, фоновая очередь задач с потоковым журналом.
4. **Сеть (`/network`)** — двойной бэкенд NetworkManager и Netplan, настройка адаптеров (Ethernet/Wi-Fi), мостов (`Bridge`), `VLAN`, `Bond`, маршрутов, `/etc/hosts`, диагностика сети и 60-секундный автооткат при потере связи.
5. **Диски (`/disks`)** — инвентаризация накопителей, диагностика S.M.A.R.T./eMMC, разметка GPT/MBR и операции с разделами, монтирование, управление `/etc/fstab`, сетевые шары SMB/CIFS и NFS, loop-образы и RAID (`mdadm`).
6. **Межсетевой экран UFW (`/firewall`)** — управление правилами IPv4/IPv6, профилями приложений, просмотр активных портов (`ss`), журнал событий и 60-секундный автооткат для защиты от самоблокировки.
7. **Резервное копирование (`/backups`)** — снимки системы (`rsync`) с откатом, образы системного диска (`.img.zst` / `.img.gz`), резервные копии папок (`rsync` с hardlinks и `tar`-архивы), расписания через `systemd`-таймеры и потоковое скачивание архивов.
8. **Сетевые папки (`/shares`)** — управление сетевыми папками Samba (SMB/CIFS) без гостевого доступа с обнаружением `smb.conf` и `usershare`, правами «Чтение» / «Чтение и запись» для конкретных пользователей, автосинхронизацией POSIX ACL, управлением SMB-паролями и мониторингом подключений (`smbstatus`).
9. **Системные настройки (`/system`)** — управление SSH-сервером, локалью консоли, датой/временем и NTP, файлом подкачки (`swap` и `vm.swappiness`), питанием системы (перезагрузка/выключение), а также настройками самой панели UTools (адрес, порт, автоматический самоподписанный HTTPS и режимы работы: служба, обычное приложение, разовый запуск).
10. **Службы и таймеры systemd (`/services`)** — управление службами и таймерами с живой телеметрией (`CPU %`, память, процессы, дисковый I/O из `cgroup`/`/proc`), настраиваемыми столбцами таблицы, кнопкой `[?]` для быстрого поиска назначения службы в Google, деревом процессов и портов, журналом `journalctl`, анализом времени загрузки (`systemd-analyze`), drop-in лимитами (`override`) и созданием собственных служб/таймеров с защитой критических юнитов.
11. **Журнал и диагностика (`/logs`)** — просмотр записей `systemd-journald` с быстрыми пресетами (`Только ошибки`, `Оборудование и ядро`, `Входы и безопасность`, `Прошлый запуск`), фильтрами по важности, службе, периоду и тексту, контекстом «до и после» по клику на событие, списком сбоев программ (`coredumpctl`), настройками хранения/степени логирования (`MaxLevelStore`) и очистки, а также экспортом `.zip`-архивов (выбранного списка или комплексного пакета для ИИ-агента).

## Безопасность и модель прав

- Веб-служба `utools.service` запускается от выделенного непривилегированного системного пользователя `utools` (без добавления в группу `sudo`).
- Вход в веб-интерфейс выполняется под реальной системной учётной записью Linux с проверкой через `su` (PTY).
- Обычные команды выполняются от имени вошедшего пользователя, а привилегированные операции — через `sudo` строго в рамках его политики `sudoers`.
- Учётные данные сессии хранятся исключительно в оперативной памяти сервера и зануляются при закрытии сессии.

## Архитектура

Решение `UTools.sln` состоит из 4 модулей со строгим односторонним направлением зависимостей (в релизном `.deb` `UTools.Web` и `UTools.Cli` объединены в единый бинарник `/usr/lib/utools/UTools.Web` с частичным IL-триммингом `TrimMode=partial`, а `/usr/bin/utools-cli` вызывает его с флагом `--cli`; веб-сервер настроен на минимальное потребление ОЗУ: Workstation GC, `HeapHardLimit=128 МиБ`, `GCConserveMemory=9`, `TieredCompilation=false`, `MALLOC_ARENA_MAX=2` и отключение THP для процесса):

| Проект | Назначение |
| :--- | :--- |
| `UTools.CommandRunner` | Базовый слой безопасного запуска Linux-утилит, PTY-аутентификации (`su`/`sudo`), управления сессиями и атомарной работы с файлами. |
| `UTools.Modules` | Единая библиотека C# API всех прикладных модулей (`SystemInfo`, `Users`, `Services`, `Packages`, `Network`, `Disks`, `Firewall`, `Backups`, `Shares`, `Logs`, `SystemSettings`). |
| `UTools.Cli` (`utools-cli`) | Консольная утилита для автоматизации, диагностики и прогона самотестов с поддержкой `--json` (точка входа `UToolsCliHost`, работает как standalone, так и через `UTools.Web --cli`). |
| `UTools.Web` | Веб-интерфейс администрирования на ASP.NET Core Blazor Server (`InteractiveServer`, `MudBlazor`) и единый релизный хост для Web и CLI. |

## Установка

Поддерживаются дистрибутивы на базе Debian / Ubuntu / Armbian для архитектур `amd64` (`linux-x64`) и `arm64` (`linux-arm64`).

### Установка из APT-репозитория (рекомендуется)

Официальный репозиторий с GPG-подписью: https://hompain.github.io/UTools/

Быстрая установка одной командой (добавит GPG-ключ, подключит репозиторий и установит пакет `utools`):

```bash
curl -fsSL https://hompain.github.io/UTools/install.sh | sudo sh
```

Для подключения репозитория без немедленной установки пакета:

```bash
curl -fsSL https://hompain.github.io/UTools/install.sh | sudo sh -s -- --repo-only
```

#### Ручное подключение репозитория (DEB822)

1. Скачайте публичный ключ подписи репозитория:

   ```bash
   sudo install -d -m 0755 /usr/share/keyrings
   sudo curl -fsSL https://hompain.github.io/UTools/utools-archive-keyring.gpg \
     -o /usr/share/keyrings/utools-archive-keyring.gpg
   sudo chmod 0644 /usr/share/keyrings/utools-archive-keyring.gpg
   ```

2. Добавьте файл источника `/etc/apt/sources.list.d/utools.sources`:

   ```bash
   sudo tee /etc/apt/sources.list.d/utools.sources >/dev/null <<EOF
   Types: deb
   URIs: https://hompain.github.io/UTools
   Suites: stable
   Components: main
   Architectures: $(dpkg --print-architecture)
   Signed-By: /usr/share/keyrings/utools-archive-keyring.gpg
   EOF
   ```

3. Обновите списки пакетов и установите UTools:

   ```bash
   sudo apt update && sudo apt install utools
   ```

#### Обновление

```bash
sudo apt update && sudo apt upgrade utools
```

### Установка из `.deb`-пакета вручную

1. Скачайте подходящий `.deb`-пакет со страницы [**Releases**](https://github.com/HOMPAIN/UTools/releases) (или из артефактов [**GitHub Actions**](https://github.com/HOMPAIN/UTools/actions)).
2. Установите пакет:

   ```bash
   sudo apt install ./utools_<version>_amd64.deb
   # или для ARM64:
   sudo apt install ./utools_<version>_arm64.deb
   ```

### Доступ к веб-интерфейсу

После установки веб-интерфейс по умолчанию доступен только локально (`localhost`):

```text
http://127.0.0.1:6060
```

Из соображений безопасности по умолчанию UTools слушает только `127.0.0.1`. Чтобы разрешить доступ из локальной сети, измените адрес прослушивания `UTOOLS_BIND_ADDRESS` (например, на `0.0.0.0` или IP нужного интерфейса) в веб-интерфейсе («Система» → «Питание и UTools») либо в файле `/etc/default/utools`.

### Настройка порта, HTTPS и режимов работы

Параметры задаются в веб-интерфейсе («Система» → «Питание и UTools») или в файле `/etc/default/utools`:

```sh
UTOOLS_BIND_ADDRESS=127.0.0.1
UTOOLS_PORT=6060
UTOOLS_HTTPS=false
UTOOLS_MODE=service
ASPNETCORE_URLS=http://127.0.0.1:6060
ASPNETCORE_ENVIRONMENT=Production
```

Доступные режимы (`UTOOLS_MODE`):
- `service` — постоянная работа в качестве системной службы `utools.service` (автозапуск);
- `manual` — обычное приложение (ручной запуск и остановка через `utools` или ярлык из меню приложений);
- `oneshot` — разовый запуск (автозавершение через 10 минут без входа или после отключения пользователя, с ожиданием завершения фоновых задач).

При `UTOOLS_HTTPS=true` UTools автоматически создаёт и использует самоподписанный сертификат ECDSA P-256.

После ручного изменения `/etc/default/utools` перезапустите службу:

```bash
sudo systemctl restart utools
```

### Управление службой, приложением и CLI

```bash
systemctl status utools
journalctl -u utools -f
utools start --open
utools status
utools stop
utools-cli --help
```

### Удаление

```bash
# Удаление пакета с сохранением конфигурации
sudo apt remove utools

# Полное удаление вместе с /var/lib/utools и системным пользователем utools
sudo apt purge utools

# Отключение APT-репозитория и удаление ключа подписи (опционально)
sudo rm -f /etc/apt/sources.list.d/utools.sources /usr/share/keyrings/utools-archive-keyring.gpg
sudo apt update
```

## Сборка из исходников и сборка `.deb` вручную

### Требования

- **.NET 10 SDK** (`10.0.x`)
- На Linux для сборки `.deb`: `dpkg-deb` (`dpkg`)

### Сборка решения

```bash
dotnet build UTools.sln -c Release
```

### Сборка `.deb`-пакета (на Linux)

```bash
./packaging/deb/build-deb.sh --arch amd64 --version 0.1.0 --output dist
# или для arm64:
./packaging/deb/build-deb.sh --arch arm64 --version 0.1.0 --output dist
```

Готовый пакет `utools_<version>_<arch>.deb` и файл контрольной суммы `.sha256` появятся в каталоге `dist/`.

## Лицензия

Проект распространяется под лицензией **GNU General Public License v3.0 (GPLv3)** — подробности в файле [LICENSE](LICENSE).
