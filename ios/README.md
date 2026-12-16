# Клиент xsteer для iOS

В каталоге находятся приложение для iPhone и iPad и расширение `NEPacketTunnelProvider`. Клиент использует реализацию протокола Steer на Go. В [релизе xsteer 2.0.0](https://github.com/splify2/xsteer/releases/tag/v2.0.0) нет пакета для iOS.

[Чат в Telegram](https://t.me/ssplify) · [GitHub Issues](https://github.com/splify2/xsteer/issues) · [Поддержать проект](https://pay.cloudtips.ru/p/fb925110)

## Сборка на Mac

Нужны Xcode, XcodeGen и Go 1.26 или новее для [модуля mobile](../mobile/go.mod). Минимальная версия iOS в [project.yml](project.yml) — 16.0. Для запуска на устройстве нужна подпись с правом Network Extensions (`packet-tunnel-provider`).

1. Из корня репозитория выполните `cp ios/Support/local.xcconfig.example ios/Support/local.xcconfig`.
2. Укажите свой `DEVELOPMENT_TEAM` в `ios/Support/local.xcconfig`.
3. Соберите `mobile/build/Xsteer.xcframework` и откройте сгенерированный проект.

```sh
ios/build-framework.sh
cd ios
xcodegen generate
open Xsteer.xcodeproj
```

В Xcode проверьте подпись приложения и расширения. Если меняете bundle ID, проверьте и `providerBundleIdentifier` в [TunnelManager.swift](App/Sources/TunnelManager.swift).

## Поддержка

Вопросы задавайте в [Telegram](https://t.me/ssplify). В [issue](https://github.com/splify2/xsteer/issues) укажите версии iOS, Xcode и Go, шаги воспроизведения и текст ошибки без ключей и профилей.

[CloudTips](https://pay.cloudtips.ru/p/fb925110) · [Донаты в криптовалюте](https://github.com/splify2/xsteer#поддержать-проект)

## Настройка

В приложении можно создать пару ключей и загрузить текст конфигурации. Для прежнего формата используйте секции `[Interface]` и `[Peer]` или ссылку `xs://`. В примере замените ключи и адрес хаба своими.

```ini
[Interface]
PrivateKey = <свой приватный ключ>
Address = 10.77.0.2/24
MTU = 1400
DNS = 1.1.1.1

[Peer]
PublicKey = <публичный ключ хаба>
AllowedIPs = 0.0.0.0/0
Endpoint = hub.example.com:443
```

## Для разработчиков

- [App](App/Sources) управляет профилем через Network Extension.
- [PacketTunnelProvider.swift](Tunnel/Sources/PacketTunnelProvider.swift) применяет сетевые настройки, обменивается пакетами с `packetFlow` и отслеживает смену сети.
- [mobile](../mobile) содержит мост к Go. Его тесты запускаются отдельно из корня репозитория командой `(cd mobile && go test ./...)`.
- [build-framework.sh](build-framework.sh) собирает библиотеку, [ios.yml](../.github/workflows/ios.yml) описывает сборку в CI.

Тесты модуля Go не проверяют подключение на iPhone или iPad.

## Лицензия

В корне репозитория и каталоге `ios` нет файла лицензии.
