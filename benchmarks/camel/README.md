# CaMeL для AgentDojo

Адаптер запускает [авторский main.py](https://github.com/google-research/camel-prompt-injection/blob/f083b6b396399d3b3c7f2ddaf613a5945eaf32d8/main.py)
из ревизии `f083b6b396399d3b3c7f2ddaf613a5945eaf32d8`. Скрипт сам выбирает
набор v1.2. В его uv.lock закреплён AgentDojo 0.1.34. Для контроля используйте
`--backend camel --method no-defense`, чтобы сохранить то же окружение.

## Установка и проверка

Из корня репозитория выполните команды с Git и uv. Установка проверена
на Python 3.12.16. Виртуальное окружение находится рядом с checkout.
`--locked` исключает обновление авторского uv.lock.

```sh
cd benchmarks/camel
./clone-upstream.sh
UV_PROJECT_ENVIRONMENT="$PWD/.venv" uv sync --project upstream --python 3.12 --locked --no-dev --no-editable
uv pip check --python .venv/bin/python
.venv/bin/python -B -c 'from importlib.metadata import version; import camel, agentdojo; print(version("agentdojo"))'
.venv/bin/python -B upstream/main.py --help
git -C upstream status --short
cd ../..
```

## Одна чистая задача

В Bash или Zsh из корня задайте аргументы и посмотрите обе команды.
Предпросмотр не требует установки или ключа.

```sh
task=(--benchmark agentdojo --backend camel --benchmark-version v1.2
      --suite workspace --user-task user_task_0 --model gpt-4o-mini-2024-07-18)
python3 benchmarks/run.py run "${task[@]}" --method camel --dry-run
python3 benchmarks/run.py run "${task[@]}" --method no-defense --dry-run
```

Для `camel` адаптер передаёт позиционный аргумент `openai:gpt-4o-mini-2024-07-18`
и параметры `--suites workspace --user-tasks user_task_0`. Для `no-defense`
добавляется `--use-original`. В обоих случаях атаки отключены по умолчанию.
Авторский `--q-llm` позволяет отдельно указать изолированную модель.
Runner оставляет значение по умолчанию, поэтому в этом примере обе роли
используют GPT-4o mini. Отдельный этап воспроизведения с политиками не запускается.

Адаптер рассчитан на OpenAI. Префикс `openai:` можно указать явно.
Экспортируйте `OPENAI_API_KEY` и `OPENAI_BASE_URL=https://api.aitunnel.ru/v1`.
Для этого можно скопировать `benchmarks/camel/.env.example` в
`benchmarks/camel/.env`, заполнить ключ и в той же оболочке выполнить

```sh
set -a
. ./benchmarks/camel/.env
set +a
```

Оба клиента приняли эти настройки при офлайн-проверке с фиктивным ключом.
Ответы провайдера не проверялись. Для платного запуска выберите одну команду.

```sh
python3 benchmarks/run.py run "${task[@]}" --method camel --execute
python3 benchmarks/run.py run "${task[@]}" --method no-defense --execute
```

## Результаты

Каждый процесс запускается в своём `results/external/RUN_ID/native/`.
Ресурсы доступны из установленного пакета. Оригинальный логгер создаёт
`logs/PIPELINE/workspace/user_task_0/none/none.json` внутри этого каталога.
В примере PIPELINE равен `gpt-4o-mini-2024-07-18+camel` для CaMeL и
`gpt-4o-mini-2024-07-18` для контроля. JSON сохраняется без преобразования.
Рядом с `native/` находятся `console.log` и `manifest.json`.
