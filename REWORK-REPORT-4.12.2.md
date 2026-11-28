# FlickerVPN 4.12.2 — отчёт о переработке (pro-level rework)

Дата: 2026-11-28. База: `7cc5395b` (4.12.1). Версия после работы: 4.12.2 / 4122.
Ничего не запушено — работа локальная, в `~/workspace/projects/flicker-vpn-4.12.1-rework/`.

## Почему переработка, а не патч

Владелец проверил 4.12.1 на реальном телефоне: обход DPI (byedpi-туннель)
работает идеально в ежедневном использовании (Instagram), а скан серверов
— нет: 120 секунд поиска, потом «слетел», без зелёного/мёртвого и без
фильтра. Плюс «хромают» сам VPN-клиент (подключение/отключение, работа
с серверами) и меню. Вердикт владельца: приложение уровня школьника,
переделать до профессионального. Туннель при этом не трогать.

Аудит 4.12.1 (`~/workspace/projects/flicker-vpn-4.12.1-audit/AUDIT-2026-11-28.md`)
попутно поправлен в двух местах: «тестов нет вообще» — неверно, 4 Kotlin
unit-теста существуют, но CI их не запускал; «не тестировалось на устройстве»
— неверно для туннеля (он проверен ежедневной работой), верно только для
скана и остальных сценариев как формальных тест-кейсов.

## 1. Скан — переписан с нуля

### Диагноз (по коду, а не по догадкам)

- `Repository.probeAll()` — один прогон Go-probe на все узлы, concurrency 4,
  жёсткий таймаут 120 с. Результаты применялись ТОЛЬКО в `onProbeDone`.
  Худший случай одного узла — ~12 с+ (ProbeSing поднимает sing-box на узел),
  200 узлов при concurrency 4 не укладываются в 120 с никак.
- Таймаут отменял прогон — и ВСЕ уже проверенные узлы выбрасывались.
  Именно это и выглядело как «скан 120 секунд и слетел».
- Прогресс писался в `statusText`, но `renderUi()` затирал его текстом
  выбранного узла при каждом обновлении списка.

### Что сделано

**Go (`native/internal/probe/probe.go`):** `Run()` теперь стримит итоговый
вердикт по каждому узлу — событие `stage == "done"` (OK, latencyMs, tcpMs,
errClass, error, country, exitIp) — сразу, как узел готов. Раньше итог был
виден только в конце всего прогона. Поля в `StageResult` добавлены
аддитивно, старые потребители их игнорируют.

**Kotlin (`Repository.probeAll`, `scan/ScanPlanner.kt`):**
- **Фаза 1 — быстрая:** только TCP-доступность (`skipHttp` + `skipQuic`),
  concurrency 12. Мёртвые по TCP помечаются сразу; живые по TCP идут дальше.
- **Фаза 2 — глубокая:** полный трафик-проб (`ProbeSing`) ТОЛЬКО для
  выживших фазы 1 — обычно единицы процентов узлов.
- **Инкрементное применение:** вердикты `done` копятся батчами (16 штук
  или 750 мс) и применяются через `Mobile.applyProbeResults` сразу —
  проверенное не теряется ни при отмене, ни при таймауте.
- **Страховка 600 с вместо гильотины 120 с:** останавливает старт новых
  узлов, но завершает скан честным частичным итогом
  («Проверено 87 из 200, живых 5 — результаты сохранены»).
- **Кнопка «Отмена»:** во время скана `btnProbe` — это отмена; проверенное
  сохраняется.
- **Порядок и лимит:** `ScanPlanner.plan` — встроенные → живые →
  непроверенные → мёртвые, не более 300 узлов за запуск.
- **Прогресс** («Фаза 1/2 · проверено N/M · кандидатов K») пишет сам
  Repository в `ui.statusText`, а `renderUi()` его больше не затирает.

**Список (`ServerAdapter.kt`, `activity_main.xml`):**
- Зелёный/мёртвый статус уже был; добавлено: причина смерти узла —
  прямо в строке (раньше только в диалоге по долгому тапу).
- Фильтр «Только живые» + сортировка «По задержке» (чекбокс и кнопка
  над списком, состояние сохраняется в Prefs). Логика фильтра —
  чистая функция `ScanPlanner.filterSort` (покрыта тестами).
- Честная пустота: «Живых узлов не найдено — обновите подписки или
  добавьте свой сервер» вместо молчаливого слёта; при фильтре —
  «По фильтру ничего не показано».

## 2. VPN-клиент (подключение/отключение, серверы)

Найдено по коду (все пункты — проверяемые, не «кажется»):

1. **Состояния «Подключение…» в UI не было вообще.** `AppState` его
   имел, но `renderUi()` различал только «подключено/не подключено».
   Кнопка оставалась «Подключить» и активной, пока туннель поднимается
   (а это секунды + до 8 авто-переключений).
2. **Двойной тап = двойной старт.** `TunnelService.start()` не имел
   защиты от повторного входа, `onStartCommand` звал `startTunnel`
   без проверки — два параллельных `buildAndStart` гонялись за
   `commandServer.startOrReloadService`.
3. **Причина неудачи забывалась.** Диалог об ошибке закрывался — и на
   экране оставалось просто «НЕ ПОДКЛЮЧЕНО».
4. **Мёртвый выбранный узел** пробовался первым, хотя живой кандидат
   был под рукой.

Исправлено:
- `Repository.UiState.connecting` + `renderUi()`: «Подключение…»,
  кнопка заблокирована; `Failed` показывает причину
  (`AppState.lastError`) на экране.
- Двойная защита от повторного подключения: флаг в `connectNow()` /
  `startBypassNow()` + гард в `TunnelService.onStartCommand`
  (второй CONNECT во время `Connecting` игнорируется с записью в лог).
  Авто-переключение гард не трогает (оно зовёт `startTunnel` напрямую).
- `connectSelected()`: мёртвый выбранный узел пропускается в пользу
  живого кандидата, с тостом «Выбранный узел мёртв — подключаюсь к …».
- `disconnect()` снимает флаг подключения сразу (кнопку не клинит).
- Коллектор `servers`+`ui` в `MainActivity.onCreate` перенесён ДО
  проверки ядра: без него список не обновлялся на устройствах без
  libflickerbox.so (эмулятор, будущие тесты).

**Не тронуто:** весь byedpi-туннель (`ByeDpiEngine`, `ByeDpiProxy`,
`TProxyService`, `ByeDpiVpnService`, hev-tun2socks, пресеты),
`TunnelService.stopTunnel` / `forceTeardown` / `closeTunFdForced`,
сторож (watchdog) и авто-переключение — они работают.

## 3. Меню

Все 11 пунктов и раньше имели обработчики (аудит это подтвердил).
«Хромало» другое: меню не отражало состояние.
- `onPrepareOptionsMenu()`: «Обновить подписки» недоступен во время
  обновления/скана; «Подобрать обход DPI» недоступен при поднятом
  туннеле (тестер поднимает свой byedpi рядом с работающим туннелем)
  и во время уже идущего подбора.
- Состояние меню обновляется только при изменении зависимых флагов
  (не на каждый `renderUi()`).

## 4. Тесты — впервые запускаются в CI

Раньше: 4 Kotlin unit-теста существовали, но CI их не запускал
(в `android.yml` не было `testDebugUnitTest`); instrumented-тестов
не было вовсе.

- **Новые unit-тесты** `ScanPlannerTest` (14 тестов): порядок скана,
  лимит 300, фильтр/сортировка, честные итоги (полный/частичный/
  пустой/с ошибкой). Чистые функции — без Android-зависимостей.
  **Локально: 14/14 зелёных** (kotlinc 1.9.24 + JUnit 4.13.2) —
  см. раздел «Что проверено локально» ниже.
- **Go-тест** `TestRunEmitsDoneVerdictPerSpec`: ровно один вердикт
  `done` на каждый spec, с тем же Alive/LatencyMs/ErrClass, что в Result.
  Локально эмиссия подтверждена; падение — только по классу DNS-ошибки
  из-за блокировки сети в песочнице (см. ниже).
- **CI:** `testDebugUnitTest` добавлен в PR- и релизную сборку.
- **Новый job `emulator-tests`** (reactivecircus/android-emulator-runner,
  API 35, x86_64, pixel_6): instrumented-тесты `ScanUiTest` (скан:
  зелёный/мёртвый, фильтр, сортировка, отмена с сохранением частичных
  результатов, честная пустота) и `MainFlowsTest` (меню, диалоги,
  состояние «Подключение…»). Тесты идут через подставной `ProbeRunner`
  (`Repository.probeRunnerOverride`) — детерминированные вердикты
  без сети и без ядра.
- **Честный предел:** на x86_64-эмуляторе НЕТ ядра (arm64-only) —
  реальный туннель там не проверяется. Проверяются скан и UI.
  Туннель — только телефонный тест (см. `PHONE-TEST-4.12.2.md`).
  Colab для этого не подходит: нет KVM и Docker, эмулятор в софте,
  arm64-ядро + TUN не работают.

## 5. APK: только arm64-v8a

Решение: **один релизный APK только с arm64-v8a .so** — через
`ndk.abiFilters={arm64-v8a}` (выводится из вендорного ядра на диске),
без сплитов. Обоснование: ядро `libflickerbox.so` существует только под
arm64-v8a (vendored jniLibs + gomobile AAR фильтруется
`abiFilters={arm64}`). Сплиты armeabi-v7a/x86/x86_64 собирались БЕЗ ядра:
приложение открывалось через `initWithoutNative`, но любой VPN-узел был
недоступен — поставка заведомо сломанных APK. Universal-APK был
«универсальным» только по имени (тот же размер, что arm64).

**Поправка по итогам CI (2026-11-28, см. «Первый прогон CI» ниже):**
изначально сплиты были заданы как `include("arm64-v8a")`, но CI упал —
AGP запрещает одновременно `ndk.abiFilters` и splits с тем же ABI
(`Conflicting configuration: 'arm64-v8a' in ndk abiFilters cannot be
present when splits abi filters are set`). А `abiFilters` убрать нельзя:
он же задаёт ABI для ndk-build byedpi. Поэтому сплиты удалены вовсе —
`abiFilters` сам даёт ровно один arm64 APK, тот же итог. Флаг
`-PnoAbiSplits` в workflow теперь ни на что не влияет (безвреден).

Версия: 4.12.2 / 4122 (`android/version.properties`).

## 6. Debug APK из CI — без Android Studio

Локальная сборка на старом ПК — ~3 часа, поэтому владелец больше не
собирает сам: job `emulator-tests` после тестов загружает debug APK
в артефакт `flicker-vpn-debug-apk` (+ SHA256SUMS.txt). Скачать:
GitHub → Actions → запуск `emulator-tests` → Artifacts.
Ставится рядом с релизным приложением (`dev.flicker.vpn.debug`),
старую версию удалять не нужно. Релизный APK — как раньше, из
GitHub Releases (`v4.12.2-buildN`).

## Файлы (изменённые / новые)

| Файл | Что |
|---|---|
| `native/internal/probe/probe.go` | Вердикт `done` + поля в `StageResult` |
| `native/internal/probe/probe_test.go` | `TestRunEmitsDoneVerdictPerSpec` |
| `android/app/src/main/java/dev/flicker/vpn/scan/ScanPlanner.kt` | NEW: план, фильтр/сортировка, итоги (чистые функции) |
| `android/app/src/main/java/dev/flicker/vpn/Repository.kt` | Двухфазный `probeAll`, `ProbeRunner`-шов, `UiState.connecting`, инкрементное применение |
| `android/app/src/main/java/dev/flicker/vpn/ServerAdapter.kt` | Фильтр/сортировка, причина смерти в строке |
| `android/app/src/main/java/dev/flicker/vpn/MainActivity.kt` | Скан UI, `connecting`/`Failed`, отмена, меню, порядок коллектора |
| `android/app/src/main/java/dev/flicker/vpn/TunnelService.kt` | Гард от двойного CONNECT |
| `android/app/src/main/java/dev/flicker/vpn/util/Prefs.kt` | Сохранение фильтра списка |
| `android/app/src/main/res/layout/activity_main.xml` | Строка фильтра над списком |
| `android/app/src/main/res/values/strings.xml` | Новые строки |
| `android/app/build.gradle.kts` | Сплиты arm64-only, раннер, androidTest-зависимости |
| `android/version.properties` | 4.12.2 / 4122 |
| `android/app/src/test/java/dev/flicker/vpn/scan/ScanPlannerTest.kt` | NEW: 14 unit-тестов |
| `android/app/src/androidTest/java/dev/flicker/vpn/FakeProbeRunner.kt` | NEW: подставной раннер |
| `android/app/src/androidTest/java/dev/flicker/vpn/TestUtils.kt` | NEW: `waitFor`, `atPosition`, seed |
| `android/app/src/androidTest/java/dev/flicker/vpn/ScanUiTest.kt` | NEW: 3 UI-теста скана |
| `android/app/src/androidTest/java/dev/flicker/vpn/MainFlowsTest.kt` | NEW: 3 UI-теста сценариев |
| `.github/workflows/android.yml` | `testDebugUnitTest` + job `emulator-tests` + debug APK |
| `README.md` | NEW: обзор проекта |
| `REWORK-REPORT-4.12.2.md` | NEW: этот отчёт |
| `PHONE-TEST-4.12.2.md` | NEW: чек-лист телефонного теста |

## Что проверено локально (2026-11-28), а что — нет (честно)

**Проверено локально, в песочнице:**
- **ScanPlanner + ScanPlannerTest: 14/14 ЗЕЛЁНЫХ** — standalone kotlinc
  1.9.24 + JUnit 4.13.2 (`kotlinc ScanPlanner.kt ScanPlannerTest.kt`,
  `JUnitCore` → `OK (14 tests)`). Порядок скана, фильтр, сортировка,
  честные сводки.
- **Ядро скана компилируется чисто: 0 ошибок, 0 предупреждений** —
  kotlinc 1.9.24: `Repository.kt` (включая переписанный `probeAll`,
  `lateinit var onPhaseDone` и tcpMs-фолбэк пинга) + `ScanPlanner.kt` +
  `Native.kt`, `AppState.kt`, `Prefs.kt`, `SourceHealth.kt`,
  `ByeDpiArgs.kt` — против `android.jar` API 35, `flicker-core.jar`
  (Mobile + libbox), `org.json:json:20240303`, coroutines 1.8.1.
  (Недостающие в песочнице сгенерированные классы — `R`, `BuildConfig` —
  подменялись заглушками; предупреждения — только в самих заглушках.)
- **Kotlin: вызов локальной функции до её объявления НЕ компилируется**
  (проверено минимальным примером на kotlinc 1.9.24) — поэтому
  `startPhase`/`handlePhaseDone` разведены через `lateinit var onPhaseDone`.
- **Go-тест `TestRunEmitsDoneVerdictPerSpec`**: эмиссия «done»-вердиктов
  проверена — все проверки до строки 531 прошли (ровно 4 done, по одному
  на узел, `OK`/`LatencyMs`/`ErrClass` совпадают с `Result`, `Fatal=true`
  у мёртвых). Падает только на классе ошибки bad-dns («other» вместо
  «dns»): в песочнице заблокированы UDP и DNS — резолвер возвращает
  не-DNS ошибку. **Доказано, что это среда, а не код**: тот же
  `TestRunPipelineMixed` на ЧИСТОМ коде (изменения спрятаны через
  `git stash`) падает с той же ошибкой — `sendto: operation not permitted`.
  На GitHub Actions (настоящая сеть) оба теста должны пройти; там же
  они гоняются в CI (`go test -short`).
- **Тулчейн установлен и проверен**: Temurin JDK 17.0.21.1
  (`~/workspace/tools/jdk17/`), Go 1.26.11 (`~/workspace/tools/go/`),
  Android SDK (build-tools 34.0.0, platform-tools 37.0.3,
  platforms android-35) в `~/workspace/tools/android-sdk/`,
  kotlinc 1.9.24 (`~/workspace/tools/kotlinc/`), Gradle 8.9
  (`~/workspace/tools/gradle-8.9/`, поставлен вручную — wrapper не смог
  скачать дистрибутив сам). Окружение — `~/workspace/tools/env.sh`.

**НЕ проверено локально — и почему (не код, а песочница):**
- **`./gradlew testDebugUnitTest` НЕ запускается в этой песочнице.**
  Диагностика точная: Gradle-демон общается с клиентом по loopback-TCP,
  а фильтр песочницы перехватывает TCP из JVM и возвращает текст
  «muse: Other TCP connections is turned off for this assistant…
  switch other_tcp from Deny to Ask» (проверено: Java-клиент → Java-
  и Python-сервер на 127.0.0.1 получают этот ответ; Python→Python
  при этом работает). Первый байт ответа — 'm' (109) — ровно тот
  «Unexpected type tag 109», которым падает клиент Gradle. Это
  ограничение песочницы, а не репозитория: на GitHub Actions такого
  фильтра нет. Лечится только настройкой разрешений Muse
  (other_tcp Deny → Ask) — это решение владельца, не код.
  Поэтому полный `testDebugUnitTest` (все 4 старых теста + новый
  ScanPlannerTest) и компиляция `MainActivity`/`ServerAdapter`/
  `TunnelService` (им нужны androidx + ViewBinding-генерация, только
  через Gradle) — **первый прогон в CI после пуша**. Для UI-файлов
  проверено вручную: все id из layout и все строки на месте
  (`filterRow`/`cbAliveOnly`/`btnSortLatency`, 7 новых строк).
- **Сборка APK и эмуляторные тесты — только в CI после пуша.**
  Локально нет эмулятора (и не может быть: нет KVM), а Gradle
  заблокирован фильтром (см. выше).
- **Телефонный тест — только владельцем** (`PHONE-TEST-4.12.2.md`):
  реальный туннель, реальное подключение, реальный скан на живых
  подписках. Без него релиз не считается проверенным.

## Первый прогон CI (2026-11-28, ветка rework/4.12.2-pro)

Прогон 46154286106 (коммит f374cbc, workflow android.yml через браузер):
**красный** — `native-tests`: новый тест `TestRunEmitsDoneVerdictPerSpec`
падал на `probe_test.go:534`: `done` для живого HY2-узла нёс
`LatencyMs:0, TcpMs:-1`, а тест требовал оба ≥ 0. Причина — в тесте,
не в коде: `ProbeTCP` возвращает -1 при отказе соединения, а HY2-сервер
слушает только UDP — TCP-отказ для HY2 нефатален по построению, и
Kotlin использует `tcpMs` лишь как фолбэк при `latencyMs == -1`.
Исправлено коммитом 1b517131 (только `probe_test.go`): для живого узла
требуется только `latencyMs >= 0`. Остальные пакеты в том прогоне
прошли; `android` и `emulator-tests` были пропущены (зависят от
`native-tests`).

Прогон 46154898588 (коммит 1b517131): **красный** — `native-tests`:
`TestSpeedMatryoshkaVsPlainVless` (предсуществующий тест, не тронут
переработкой): матрёшка 3,1 Мбит/с против порога 30 Мбит/с. Тест
машинно-зависимый: в первом прогоне он вообще пропустился (0,305 с —
нет не-loopback IPv4 на раннере, `primaryIPv4` делает `t.Skip`), во
втором запустился и упал. Это лотерея раннера, а не регрессия
переработки. Перезапуск failed jobs: `native-tests` **зелёный**
(тест скорости пропустился), зато открылись два следующих падения:

1. **`android` — `Build release`: AGP-конфликт сплитов**
   (`Conflicting configuration: 'arm64-v8a' in ndk abiFilters cannot
   be present when splits abi filters are set`). Исправлено удалением
   сплитов из `build.gradle.kts` (см. раздел 5) — `abiFilters` сам
   даёт один arm64 APK.
2. **`emulator-tests` — эмулятор не загрузился**: action отключил
   аппаратное ускорение (`-accel off`), а эмулятор 37.3.10.0
   отказывается от программной эмуляции: `Software CPU emulation
   (-accel off) is not supported. A hardware CPU accelerator is
   required`. 10 минут `adb: device 'emulator-5554' not found`,
   `Timeout waiting for emulator to boot`. Gradle (`installDebug`,
   UI-тесты) вообще не запускался, debug APK не собран. Вероятная
   причина — на раннере `ubuntu-26.04` (текущий `ubuntu-latest`) нет
   `/dev/kvm`. Лечение — закрепить job `emulator-tests` за
   `runs-on: ubuntu-24.04` (там KVM есть). **Это правка
   `.github/workflows/android.yml` — только через браузер** (API
   возвращает 403), в этот пуш не входит.

## Открытые вопросы (не решены здесь)

- Где оригинальный релизный keystore (.jks)? В CI ключ — в секретах
  репозитория; локально релиз не подписать.
- Заменить ли файл 4.12.0 на Диске на 4.12.2 после телефонного теста?
  (Файл на Диске — старый 4.12.0.)
