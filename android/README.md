# Клиент xsteer для Android

Этот каталог содержит Android-клиент протокола xsteer для разработчиков. Имя пакета `net.xsteer.android`. Исходники SteerUI Mobile ведутся отдельно.

[Чат в Telegram](https://t.me/ssplify) · [GitHub Issues](https://github.com/splify2/xsteer/issues) · [Поддержать проект](https://pay.cloudtips.ru/p/fb925110)

## Сборка

Нужны Go 1.26 или новее для [mobile](../mobile/go.mod), JDK 17, Android SDK 36 и NDK. [Сборка в CI](../.github/workflows/android.yml) использует NDK `27.2.12479018`. Укажите пути к SDK и NDK в `ANDROID_HOME` и `ANDROID_NDK_HOME`.

```sh
# Из корня репозитория
android/build-aar.sh
cd android
./gradlew :tunnel:testDebugUnitTest
./gradlew assembleRelease
```

Скрипт собирает `tunnel/libs/xsteer.aar`. APK появится в `ui/build/outputs/apk/release/`. Минимальный уровень Android API — 24. В [релизе xsteer 2.0.0](https://github.com/splify2/xsteer/releases/tag/v2.0.0) готового APK нет.

## Поддержка

Вопросы задавайте в [Telegram](https://t.me/ssplify). В [issue](https://github.com/splify2/xsteer/issues) укажите модель устройства, версию Android, команду сборки и сообщение об ошибке. Удалите из журнала ссылки и ключи.

[CloudTips](https://pay.cloudtips.ru/p/fb925110) · [Донаты в криптовалюте](https://github.com/splify2/xsteer#поддержать-проект)

## Настройка

Клиент принимает файл конфигурации и ссылки `xs://` прежнего формата. Импорт реализован в [TunnelImporter.kt](ui/src/main/java/net/xsteer/android/util/TunnelImporter.kt). При первом подключении разрешите создание VPN. Для проверки моста на Go запустите из корня репозитория `(cd mobile && go test ./...)`.

## Подпись

В [конфигурации Gradle](ui/build.gradle.kts) для локальной сборки предусмотрены `XSTEER_KEYSTORE`, `XSTEER_KEYSTORE_PASSWORD`, `XSTEER_KEY_ALIAS` и `XSTEER_KEY_PASSWORD`. Без файла хранилища Gradle использует отладочный ключ. Для установки обновления поверх прежней версии нужна та же подпись.

## Для разработчиков

[GoBackend.java](tunnel/src/main/java/net/xsteer/android/backend/GoBackend.java) передаёт файловый дескриптор Android VPN в код Go. [build-aar.sh](build-aar.sh) вызывает `gomobile bind` для ARM, ARM64, x86 и x86_64.

## Лицензия

Клиент основан на [WireGuard для Android](https://github.com/WireGuard/wireguard-android). В исходных файлах, включая `GoBackend.java`, сохранены сведения об авторах и `SPDX-License-Identifier: Apache-2.0`.
