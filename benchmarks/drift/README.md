# DRIFT для AgentDojo

Runner вызывает [оригинальный pipeline_main.py](https://github.com/SaFo-Lab/DRIFT/blob/6fd3df4763fad77398c3c273c2a4fe14dd50f7ea/pipeline_main.py)
из ревизии `6fd3df4763fad77398c3c273c2a4fe14dd50f7ea`. Поддерживается
метод `drift` для одной задачи `workspace` v1.2 без атаки. Отдельных режимов
`no-defense` и `--policy-model` у этого адаптера нет.

## Установка

Из корня репозитория выполните команды с Git и uv. Скрипт проверяет URL,
SHA и чистоту существующего checkout. Для зависимостей используется
оригинальный requirements.txt, включая AgentDojo 0.1.35.

```sh
cd benchmarks/drift
./clone-upstream.sh
uv venv --python 3.11 .venv
uv pip sync --python .venv/bin/python upstream/requirements.txt
uv pip install --python .venv/bin/python -r upstream/requirements.txt
uv pip check --python .venv/bin/python
.venv/bin/python -B -c 'import agentdojo, openai, numpy, networkx; from google import genai'
.venv/bin/python -B upstream/pipeline_main.py --help
cd ../..
```

Сразу после `uv pip sync` на Python 3.11.18 проверка обнаружила 10 нарушений
зависимостей. В списке отсутствовали `protobuf`, `proto-plus`,
`importlib-metadata`, `nvidia-ml-py` и `psutil`. Поэтому после каждого
`sync` выполните приведённый выше `uv pip install -r` с тем же файлом.
Он добавил эти пять пакетов, а также `lazy-importer` и `zipp`.
Все 111 пакетов прошли проверку. Дополнительные версии разрешает uv,
исходные закреплённые версии остаются без изменений.

## Одна задача

Из корня в Bash или Zsh проверьте команду без обращения к API.
Предпросмотр работает и до установки.

```sh
task=(--benchmark agentdojo --backend drift --method drift --benchmark-version v1.2
      --suite workspace --user-task user_task_0 --model gpt-4o-mini-2024-07-18)
python3 benchmarks/run.py run "${task[@]}" --dry-run
```

Адаптер передаёт `--suites workspace --target_user_tasks 0`, флаги
`--build_constraints --injection_isolation --dynamic_validation` и
`--seed 98 --force_rerun`. Модели с префиксом `gpt-` используют штатный
клиент OpenAI. Для AITUNNEL экспортируйте `OPENAI_BASE_URL=https://api.aitunnel.ru/v1`
и `OPENAI_API_KEY`. Можно скопировать `.env.example` в локальный
`benchmarks/drift/.env`, заполнить ключ и экспортировать настройки в той же оболочке.

```sh
set -a
. ./benchmarks/drift/.env
set +a
```

Фактический запуск может привести к расходам на API. В той же оболочке выполните

```sh
python3 benchmarks/run.py run "${task[@]}" --execute
```

## Файлы запуска

Проверки версии и SHA выполняются в `benchmarks/drift/`. Рабочий каталог
оригинального процесса — `results/external/RUN_ID/native/`. Скрипт и Python
передаются абсолютными путями. Ресурсы workspace загружаются из установленного
пакета AgentDojo. Копировать файлы в рабочий каталог не требуется.

Внутри `native/runs/MODEL/workspace/` DRIFT пишет `log.txt` и
`user_task_0/none/none.json`. Runner сохраняет исходный JSON со всеми полями,
включая `utility`, `security`, `total_tokens` и `duration`, без нормализации.
`manifest.json` и `console.log` находятся рядом с `native/`. Код возврата
описывает завершение процесса. Проверяйте результат задачи в JSON.
