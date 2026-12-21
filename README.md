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

1. **Пользователи и группы (`/users`)** — просмотр, создание, редактирование и удаление учётных записей и групп, управление блокировками, SSH-ключами и активными сессиями.
2. **Пакеты и автообновления APT/dpkg (`/packages`)** — статус пакетов и обновлений, поиск и установка/удаление пакетов, работа с локальными `.deb`, репозиториями (`.list` и DEB822 `.sources`), историей операций и `unattended-upgrades`, фоновая очередь задач с потоковым журналом.
3. **Сеть (`/network`)** — двойной бэкенд NetworkManager и Netplan, настройка адаптеров (Ethernet/Wi-Fi), мостов (`Bridge`), `VLAN`, `Bond`, маршрутов, `/etc/hosts`, диагностика сети и 60-секундный автооткат при потере связи.
4. **Диски (`/disks`)** — инвентаризация накопителей, диагностика S.M.A.R.T./eMMC, разметка GPT/MBR и операции с разделами, монтирование, управление `/etc/fstab`, сетевые шары SMB/CIFS и NFS, loop-образы и RAID (`mdadm`).
5. **Межсетевой экран UFW (`/firewall`)** — управление правилами IPv4/IPv6, профилями приложений, просмотр активных портов (`ss`), журнал событий и 60-секундный автооткат для защиты от самоблокировки.
6. **Резервное копирование (`/backups`)** — снимки системы (`rsync`) с откатом, образы системного диска (`.img.zst` / `.img.gz`), резервные копии папок (`rsync` с hardlinks и `tar`-архивы), расписания через `systemd`-таймеры и потоковое скачивание архивов.
7. **Сетевые папки (`/shares`)** — управление сетевыми папками Samba (SMB/CIFS) без гостевого доступа с обнаружением `smb.conf` и `usershare`, правами «Чтение» / «Чтение и запись» для конкретных пользователей, автосинхронизацией POSIX ACL, управлением SMB-паролями и мониторингом подключений (`smbstatus`).

## Безопасность и модель прав

- Веб-служба `utools.service` запускается от выделенного непривилегированного системного пользователя `utools` (без добавления в группу `sudo`).
- Вход в веб-интерфейс выполняется под реальной системной учётной записью Linux с проверкой через `su` (PTY).
- Обычные команды выполняются от имени вошедшего пользователя, а привилегированные операции — через `sudo` строго в рамках его политики `sudoers`.
- Учётные данные сессии хранятся исключительно в оперативной памяти сервера и зануляются при закрытии сессии.

## Архитектура

Решение `UTools.sln` состоит из 4 модулей со строгим односторонним направлением зависимостей:

| Проект | Назначение |
| :--- | :--- |
| `UTools.CommandRunner` | Базовый слой безопасного запуска Linux-утилит, PTY-аутентификации (`su`/`sudo`), управления сессиями и атомарной работы с файлами. |
| `UTools.Modules` | Единая библиотека C# API всех прикладных модулей (`Users`, `Packages`, `Network`, `Disks`, `Firewall`, `Backups`, `Shares`). |
| `UTools.Cli` (`utools-cli`) | Консольная утилита для автоматизации, диагностики и прогона самотестов с поддержкой `--json`. |
| `UTools.Web` | Веб-интерфейс администрирования на ASP.NET Core Blazor Server (`InteractiveServer`, `MudBlazor`). |

## Установка из `.deb`-пакета

Поддерживаются дистрибутивы на базе Debian / Ubuntu / Armbian для архитектур `amd64` (`linux-x64`) и `arm64` (`linux-arm64`).

1. Скачайте подходящий `.deb`-пакет со страницы [**Releases**](https://github.com/HOMPAIN/UTools/releases) (или из артефактов [**GitHub Actions**](https://github.com/HOMPAIN/UTools/actions)).
2. Установите пакет:

   ```bash
   sudo apt install ./utools_<version>_amd64.deb
   # или для ARM64:
   sudo apt install ./utools_<version>_arm64.deb
   ```

3. После установки веб-интерфейс доступен по адресу:

   ```text
   http://<host>:5080
   ```

### Настройка порта и адреса

Параметры службы задаются в файле `/etc/default/utools`:

```sh
ASPNETCORE_URLS=http://0.0.0.0:5080
ASPNETCORE_ENVIRONMENT=Production
```

После изменения перезапустите службу:

```bash
sudo systemctl restart utools
```

### Управление службой и CLI

```bash
systemctl status utools
journalctl -u utools -f
utools-cli --help
```

### Удаление

```bash
# Удаление пакета с сохранением конфигурации
sudo apt remove utools

# Полное удаление вместе с /var/lib/utools и системным пользователем utools
sudo apt purge utools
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
