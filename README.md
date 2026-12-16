# xsteer

xsteer — протокол и сеть нод Steer. В этом репозитории находятся нода `xnode` и клиенты на Go, а на OpenWrt подключением управляет [плагин Steer](https://github.com/splify2/steer/blob/main/docs/xsteer.md).

[Чат в Telegram](https://t.me/ssplify) · [GitHub Issues](https://github.com/splify2/xsteer/issues) · [CloudTips](https://pay.cloudtips.ru/p/fb925110) · [Криптовалюта](#поддержать-проект)

## Быстрый старт

Получите у администратора сети приглашение `xs2://` или профиль. Не публикуйте их в чате или Issues.

- **OpenWrt.** Выполните `steer plugin status xsteer`. Если плагин отсутствует, установите его командой `steer plugin install xsteer`. [Импорт приглашения на роутере](https://github.com/splify2/steer/blob/main/docs/xsteer.md#приглашение).
- **Windows.** Скачайте [установщик 2.0.0](https://github.com/splify2/xsteer/releases/tag/v2.0.0) под x64 или ARM64. Вставьте приглашение в окно приложения или выберите «Открыть QR», затем нажмите «Подключиться».
- **Linux.** Из [того же релиза](https://github.com/splify2/xsteer/releases/tag/v2.0.0) скачайте архив `xsteer-linux-*.tar.gz` и `SHA256SUMS`. Пример для amd64 с готовым профилем `client.conf`.

```sh
sha256sum --check --ignore-missing SHA256SUMS
```

Убедитесь, что напротив имени архива стоит `OK`, затем распакуйте и проверьте профиль.

```sh
tar -xzf xsteer-linux-amd64.tar.gz
./xsteer version
./xsteer check client.conf
```

Команда `check` не запускает туннель. [Запуск туннеля на Linux](docs/deploy.md).

## Поддержка

Вопросы задавайте в [Telegram](https://t.me/ssplify). В [issue](https://github.com/splify2/xsteer/issues) укажите версии клиента и хаба, ОС и текст ошибки. Уберите ключи, ссылки и содержимое профилей.

## Поддержать проект

[CloudTips](https://pay.cloudtips.ru/p/fb925110)

<details>
<summary>Донаты в криптовалюте</summary>

**Bitcoin (BTC)**

`bc1q0d2j8zgrfnr33j83y9hza3mk0py8xtpzg5wxxv`

<img src="docs/img/donate-btc.png" width="144" alt="QR для Bitcoin (BTC)">

**TON и USDT в сети TON**

`UQA_zsyjS1uVC4r0aGfCiY6skZvMsqeeUb7K425eq42KYVai`

<img src="docs/img/donate-ton.png" width="144" alt="QR для TON и USDT в сети TON">

В кошельке выберите Toncoin (TON) или USDT. Отправляйте USDT только в сети TON. Ethereum и Tron для этого адреса не подходят.

**Только ETH в сети Ethereum**

`0xD6dc71Eba770A4527a94FBa9D369cf6f2B2CFB15`

<img src="docs/img/donate-eth.png" width="144" alt="QR для ETH в сети Ethereum">

</details>

## Форматы подключения

`ProviderRoot` в профиле включает xsteer 2. Для обычного TLS на клиенте нужен `TLSName`. Для ввода приглашения через stdin на Linux выполните `./xsteer bootstrap client.conf < invitation`. Укажите новое имя файла. Если администратор должен одобрить заявку, [продолжите регистрацию](docs/deploy.md#профиль-xsteer-2) с сохранённым ключом. Ссылки `xs://` относятся к прежнему протоколу.

## Документация

- [Linux и xs-quick](docs/deploy.md) · [Приложение Windows](docs/windows-app.md) · [Загрузки xdown](docs/xdown.md)
- [Установка ноды и подключение устройств](docs/node.md) · [Протокол xsteer 2](docs/protocol.md) · [Выбор маршрута](docs/xlink-routing.md)
- [Плагин Steer для OpenWrt](https://github.com/splify2/steer/blob/main/docs/xsteer.md) · [Контрольные примеры](testvectors)

## Для разработчиков

Для сборки CLI и ноды из корня репозитория нужен Go 1.25 или новее. Параметр `-X` задаёт метку локальной сборки. Без него CLI выводит значение `0.1.0` из исходного кода.

```sh
go build -ldflags "-X main.Version=dev" -o build/xsteer ./cmd/xsteer
go build -o build/xnode ./cmd/xnode
go test ./cmd/xsteer ./conf ./invite ./link ./bootstrap ./service ./xlink
```

[Зависимости](go.mod) · [CI](.github/workflows/ci.yml) · [Транспорт Windows](docs/windows.md) · [Замеры xtun](docs/xtun-performance.md)

Для сборки мобильных клиентов из [android](android/README.md) и [ios](ios/README.md) нужен отдельный Go-модуль [mobile](mobile/go.mod). Пакет SteerUI Mobile для Android в релиз xsteer 2.0.0 не входит.

## Лицензия

В корне репозитория нет файла лицензии.
