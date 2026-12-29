# Как пользоваться ssh-config-check

Это небольшой учебный анализатор серверной конфигурации OpenSSH (`0.2.0`). Он объясняет наблюдения, показывает строки исходного файла и умеет сравнивать два снимка. Систему не меняет.

## Первый запуск

```bash
python -m ssh_config_check --demo
python -m ssh_config_check --config examples/review.conf
```

В демо специально включены вход root и аутентификация паролем, чтобы было что разобрать. Это не шаблон настройки сервера.

## Что проверяется

Поддерживаются 13 простых скалярных параметров:

- `PermitRootLogin`, `PasswordAuthentication`, `PermitEmptyPasswords`, `PubkeyAuthentication`, `StrictModes`, `KbdInteractiveAuthentication`, `LogLevel`
- `X11Forwarding`, `PermitUserEnvironment`, `AllowAgentForwarding`, `AllowTcpForwarding`, `PermitTunnel`, `MaxAuthTries`

Для `PermitUserEnvironment` понимаются только `yes`/`no` (списки шаблонов дают `UNKNOWN`). Для `AllowTcpForwarding` предупреждение ставится при `yes`/`all` (`local`/`remote`/`no` идут как `INFO`). Для `PermitTunnel` предупреждение ставится для любых значений, кроме `no`. Для `MaxAuthTries` требуется положительное целое, предупреждение ставится при значении выше `6`.

Встроенный `#` внутри строки не считается комментарием (как и в `sshd_config(5)`), а `#` в кавычках остаётся обычным символом. Вход читается как UTF-8 с поддержкой необязательного BOM (`utf-8-sig`), что удобно для снимков из PowerShell на Windows. Лимит — 1 MiB на каждый источник.

## Как читать результат

- `WARN` — настройка требует внимания с учётом твоей задачи.
- `INFO` — известное значение, но не обещание безопасности.
- `UNKNOWN` — информации не хватает, синтаксис не поддерживается или параметр продублирован в `--effective`.

Например, пароль может использоваться вторым фактором, поэтому предупреждение о `PasswordAuthentication` не доказывает уязвимость. Keyboard-interactive часто участвует в MFA и само по себе не считается проблемой. Для записей без значения в текстовом выводе двоеточие и `None` не печатаются.

## Include, Match, stdin и сравнение

В режиме `--config` анализируются только явные глобальные значения до первого `Match`. Подключаемые файлы не открываются, контексты `Match` не вычисляются, значения по умолчанию не подставляются. `UNKNOWN` об этих ограничениях останется в отчёте.

Для итоговых значений используй OpenSSH: сначала вручную проверь доверенный файл через `sshd -t -f FILE`, затем сохрани вывод `sshd -T -f FILE -C user=USER,host=HOST,addr=IP` или передай его напрямую через `stdin` (`-`):

```bash
python -m ssh_config_check --effective effective.txt
sshd -T -f FILE -C user=deploy,host=client.example,addr=192.0.2.10 | python -m ssh_config_check --effective -
python -m ssh_config_check --compare root.txt deploy.txt
python -m ssh_config_check --compare before.conf after.conf --mode config --format json
```

Параметры пользователя, адреса и хоста должны соответствовать нужному подключению. Один контекст не описывает все подключения. Утилита не проверяет происхождение сохранённого вывода и не определяет настройки уже работающего демона. При дубликате поддерживаемого ключа в `--effective` и запись `duplicate`, и сам ключ помечаются как `UNKNOWN`.

В `--compare` можно передать `-` вместо одного из двух файлов (но не обоих сразу). По умолчанию используется режим `effective`; для статических конфигов укажи `--mode config`.

## JSON и тесты

```bash
python -m ssh_config_check --demo --format json
python -m unittest discover -s tests -v
```

Без `--strict` готовый отчёт означает код 0. С `--strict`: `UNKNOWN` (на любой стороне для `--compare`) — код 2, иначе `WARN` (в `after` для `--compare`) — код 1, иначе 0. Даже нулевой код не означает полную проверку сервера.

Для начала прочитай `analyzer.py`, затем `tests/test_analyzer.py`: тесты показывают порядок директив, неполные данные, сравнение снимков и обработку ошибок. Не меняй доступ к удалённому серверу, не проверив альтернативный вход.
