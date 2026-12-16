# Клиент xsteer для Linux

Для подключения к сети нод Steer нужны профиль или приглашение от администратора. Для развёртывания своей ноды см. [инструкцию xnode](node.md).

## Установка

Из [релиза 2.0.0](https://github.com/splify2/xsteer/releases/tag/v2.0.0) скачайте `SHA256SUMS` и архив для своей архитектуры в один каталог. Для Linux x86_64 выберите `amd64`, для aarch64 — `arm64`.

```sh
sha256sum --check --ignore-missing SHA256SUMS
```

Проверьте, что напротив имени скачанного архива стоит `OK`. Пример для amd64 на Linux с GNU coreutils.

```sh
tar -xzf xsteer-linux-amd64.tar.gz
sudo install -m 755 xsteer /usr/local/sbin/xsteer
/usr/local/sbin/xsteer version
```

Если `/usr/local/sbin` отсутствует в `PATH`, выполните `export PATH="/usr/local/sbin:$PATH"`.

## Профиль xsteer 2

Если у вас готовый профиль, ограничьте права на файл и проверьте его без запуска туннеля.

```sh
chmod 600 client.conf
xsteer check client.conf
```

Если у вас приглашение `xs2://`, запишите его одной строкой в файл `invitation` с доступом только для владельца. Для импорта укажите новое имя профиля. Приглашение содержит данные доступа.

```sh
umask 077
xsteer bootstrap client.conf < invitation
```

При успешной регистрации проверьте `xsteer check client.conf`. Если команда сообщила об ожидании одобрения и сохранила заявку, дождитесь подтверждения у администратора и используйте тот же файл.

```sh
xsteer enroll client.conf approved.conf
xsteer check approved.conf
```

В дальнейших командах подставьте `approved.conf` вместо `client.conf`. Порядок выдачи сертификатов описан в [спецификации](protocol.md#развёртывание-сети).

## Запуск туннеля

Для запуска в терминале нужен доступ к TUN и настройке сети. Убедитесь, что маршруты `AllowedIPs` в профиле соответствуют нужным сетям.

```sh
sudo /usr/local/sbin/xsteer up client.conf --dev home
```

Остановите процесс через Ctrl+C. Для фонового запуска используйте `xs-quick`.

## xs-quick

Скачайте [скрипт](https://github.com/splify2/xsteer/blob/v2.0.0/contrib/xs-quick) и [юнит systemd](https://github.com/splify2/xsteer/blob/v2.0.0/contrib/xs-quick%40.service) или возьмите их из каталога `contrib` исходников этой версии. Следующие команды выполняются из корня исходников. Укажите путь к проверенному профилю.

```sh
sudo install -m 755 contrib/xs-quick /usr/local/sbin/xs-quick
sudo /usr/local/sbin/xs-quick add home < client.conf
sudo /usr/local/sbin/xs-quick up home
sudo /usr/local/sbin/xs-quick status home
sudo /usr/local/sbin/xs-quick down home
```

- `add` принимает конфигурацию или ссылку прежнего формата `xs://` через stdin. Приглашение `xs2://` сначала импортируйте через `xsteer bootstrap`.
- Имя туннеля становится именем устройства, предел 15 знаков. `home` соответствует `/etc/xsteer/home.conf`, при отсутствии файла используется `/etc/xsteer/home.link`. Каталог создаётся с правами `0700`, профиль с `0600`. Команда `add` проверяет содержимое до записи и не заменяет существующий файл.
- `xs-quick list` показывает сохранённые туннели. Журнал для `home` находится в `/run/xsteer/home.log`. Вывод `xs-quick strip home` содержит закрытый ключ. Не прикладывайте его к issue.

### Команды в конфигурации

Перед запуском проверьте `PreUp`, `PostUp`, `PreDown` и `PostDown`. Скрипт выполняет их с правами запускающего пользователя и подставляет имя устройства вместо `%i`. При ошибке такой команды скрипт печатает предупреждение и продолжает работу. Не запускайте чужие команды с правами root.

При `Table = off` скрипт передаёт клиенту `--no-routes`. Остальные значения `Table` отклоняются. Сам CLI не принимает эти ключи, поэтому `xs-quick` убирает их из временной копии в `/run/xsteer`.

### Автозапуск через systemd

Остановите запущенный вручную туннель. Для уже добавленного профиля `home` выполните

```sh
sudo install -m 644 contrib/xs-quick@.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now xs-quick@home
sudo /usr/local/sbin/xs-quick status home
```

Юнит использует `Type=oneshot` и `RemainAfterExit=yes`. Если клиент завершится после старта, systemd не перезапустит его. Проверяйте процесс через `xs-quick status`. Отключить автозапуск и остановить туннель можно командой `sudo systemctl disable --now xs-quick@home`.
