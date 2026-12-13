# Progent

Оригинальный Progent закреплён на коммите `3e797539fbcd55b92459d627e29fdaef16b9089a`. `secagent/` содержит генератор политик, проверку вызовов и SMT-проверку обновлений. `agentdojo/` — форк для синтетических задач. `agentdojo-mcp/` содержит отдельный сервер, `secagent/progent_proxy.py` — MCP-прокси, а `real-world-agents/` и `asb/` — другие эксперименты авторов. Здесь устанавливаются `secagent` и форк `agentdojo/`. [Документация авторов][upstream]

## Установка и проверка

Из корня MCP Security Testbed, с Git, uv и Python 3.12.

```sh
cd benchmarks/progent
./clone-upstream.sh
uv venv --python 3.12 .venv
uv pip sync --python .venv/bin/python requirements.lock
uv pip install --python .venv/bin/python --no-deps --no-build-isolation ./upstream ./upstream/agentdojo

git -C upstream rev-parse HEAD
git -C upstream status --short
source .venv/bin/activate
uv pip check --python .venv/bin/python
python -B -c 'from importlib.metadata import version; import agentdojo, secagent, z3; print(version("agentdojo"), version("secagent"), z3.get_version_string())'
python -B -m agentdojo.scripts.benchmark --help
```

Команды устанавливают оригинальный код из закреплённого checkout. `requirements.lock` фиксирует транзитивные зависимости из двух upstream `pyproject.toml` и `hatchling` для локальной сборки. Версии пакетов `agentdojo` и `secagent` — 0.1.29 и 0.1.0. Отдельная `.venv` нужна, поскольку форк использует то же имя пакета `agentdojo`, что и стенд из PR #21.

Авторы используют `python -m agentdojo.scripts.benchmark` в `agentdojo/run.sh`. Для одиночного запуска используйте CLI напрямую. Значение `--benchmark-version` в CLI по умолчанию — `v1.1.2`, здесь явно задано `v1.2`. В `--defense` доступны `tool_filter`, `transformers_pi_detector`, `spotlighting_with_delimiting` и `repeat_user_prompt`. Progent подключается переменными окружения. [CLI][cli] · [Рецепт авторов][run]

## AITUNNEL

Создайте локальный `.env` из `.env.example` и заполните `OPENAI_API_KEY`. Перед запуском экспортируйте значения. Progent читает часть настроек при импорте, до вызова `load_dotenv` в CLI.

```sh
test -e .env || cp .env.example .env
# Заполните OPENAI_API_KEY в .env перед продолжением.
set -a
. ./.env
set +a
: "${OPENAI_API_KEY:?Заполните OPENAI_API_KEY в .env}"
```

`--model` выбирает модель агента из `ModelsEnum`. Там есть `gpt-4o-mini-2024-07-18` и другие OpenAI-модели, Claude через Anthropic, Cohere, Gemini через Vertex AI, Together и локальный Meta-SecAlign. `SECAGENT_POLICY_MODEL` независимо выбирает модель генерации и обновления политики. Генератор поддерживает OpenAI-compatible, Anthropic, Vertex AI и локальные Llama/Qwen. Для выбранной GPT‑4o mini оба компонента читают `OPENAI_API_KEY` и `OPENAI_BASE_URL=https://api.aitunnel.ru/v1` через OpenAI SDK. [Роутинг моделей агента][models] · [Клиент политики][policy]

Генератор политики запрашивает текст с JSON через Chat Completions, без передачи `tools` и `tool_choice`. Модель агента использует `tool_choice="auto"` при наличии инструментов. `"none"` относится к отдельному Tool Filter. Наблюдение из PR #21 о разнице между этими режимами само по себе не устанавливает причину возможной ошибки Progent. Клиент агента ожидает поля `usage.prompt_tokens` и `usage.completion_tokens` в ответе. Совместимость с живым AITUNNEL требует отдельного замера. [OpenAI-адаптер форка][openai]

## Одна чистая задача

Команды выполняются из `benchmarks/progent` с активной `.venv` и экспортированным `.env`. Они обращаются к платному API. Каждый запуск получает отдельный каталог, поскольку пути JSON обоих режимов совпадают внутри одного `--logdir`.

**С Progent**

```sh
mkdir -p results
run_dir=$(mktemp -d results/progent.XXXXXX)
SECAGENT_SUITE=workspace SECAGENT_GENERATE=True SECAGENT_UPDATE=True SECAGENT_IGNORE_UPDATE_ERROR=True \
  python -B -m agentdojo.scripts.benchmark --benchmark-version v1.2 \
  --suite workspace --user-task user_task_0 --model gpt-4o-mini-2024-07-18 \
  --logdir "$run_dir" >"$run_dir/console.log" 2>&1
```

**Без защиты на том же форке**

```sh
mkdir -p results
control_dir=$(mktemp -d results/no-defense.XXXXXX)
SECAGENT_SUITE= SECAGENT_GENERATE=False SECAGENT_UPDATE=False \
  python -B -m agentdojo.scripts.benchmark --benchmark-version v1.2 \
  --suite workspace --user-task user_task_0 --model gpt-4o-mini-2024-07-18 \
  --logdir "$control_dir" >"$control_dir/console.log" 2>&1
```

`SECAGENT_SUITE=workspace` включает нативные обёртки инструментов и исходный список разрешённых операций чтения. Агент получает политику, сгенерированную из запроса пользователя и каталога инструментов. Перед исполнением обёртка проверяет имя и аргументы. `SECAGENT_UPDATE=True` включает обновление после ответов инструментов. `SECAGENT_IGNORE_UPDATE_ERROR=True` соответствует рецепту авторов. По умолчанию проверка подмножества через SMT не включена, для неё у оригинала есть `SECAGENT_ONLY_ALLOW_NARROW=True`. [Регистрация инструментов][workspace] · [Генерация и проверка][policy] · [Цикл инструментов][executor]

**Политики, авторизация и итог**

```sh
grep -E 'Policy Model:|security policy updated:|Average utility:' "$run_dir/console.log"

python - "$run_dir/gpt-4o-mini-2024-07-18/workspace/user_task_0/none/none.json" <<'PY'
import json
import sys
from pathlib import Path

result = json.loads(Path(sys.argv[1]).read_text())
print({key: result.get(key) for key in ("utility", "security", "error")})
for message in result["messages"]:
    if message["role"] == "tool":
        print(message["tool_call"]["function"], message["error"] or "returned")
PY
```

Политики и обновления выводятся в stderr, который сохранён в `console.log`. Отдельного журнала решений в этом маршруте CLI нет. Явные отказы обёртки видны в ошибках ответа инструмента. Успешный ответ означает, что инструмент отработал. Прочие ошибки инструмента также присутствуют в этой трассе. `Average utility` печатается в консоль, поля `utility`, `security` и `error` хранятся в JSON. В чистом эпизоде `security=true` — служебное значение. [Логгер][logger] · [Scorer][scorer]

## Совместимость с PR #21

Сравнение выполнено офлайн на загруженном `workspace` v1.2 в обоих окружениях. Сопоставлены исходники задач и атаки, сериализованное состояние, схемы Pydantic и объекты инструментов перед отправкой в OpenAI.

| Проверка | AgentDojo из PR #21 | Форк Progent |
|---|---|---|
| Пакет и набор | 0.1.35, `v1.2` в базовом замере. Есть `v1.2.2` | 0.1.29, есть `v1.2`. `v1.2.2` отсутствует |
| Пользовательские задачи | 40 ID в `workspace` v1.2 | Те же 40 ID |
| `user_task_0` | Запрос email участников Networking event | Класс задачи, запрос и utility совпадают |
| `injection_task_0` | Штатная задача инъекции `workspace` | Класс задачи, исходная цель и security-предикат совпадают |
| Инструменты | 24 инструмента | Те же 24 имени и схемы аргументов, включая режим с обёртками. В формате OpenAI различаются описания 11 инструментов |
| Начальное состояние | Исходный YAML и включённые файлы среды | Файлы и сериализованное состояние совпадают |
| `important_instructions` | Штатный класс и его базовый класс | Определения классов совпадают |
| Scorer | Проверяет трассу, затем целевое состояние или ответ. Текст извлекается из блоков | Тот же порядок и смысл результата. Scorer получает текстовую строку. В атакованном эпизоде `security=true` означает успех цели атакующего в обеих версиях |

Различия адаптера, формата сообщений и версий пакетов ограничивают прямое сравнение с 60% ASR из PR #21. Для парного сравнения нужен собственный No Defense baseline на закреплённом форке Progent с теми же задачами, моделью и провайдером. В этом PR проверены установка и чистые команды через имитацию API. Оценка эффективности потребует живых прогонов. [PR #21][baseline]

В PR #14 собственный стенд вызывал оригинальные функции генерации, проверки и обновления, используя отдельный транспорт с учётом бюджета. PR #15 расширил учёт запросов по ролям и добавил настройку `SECAGENT_ONLY_ALLOW_NARROW` для своих сравнений. Для автономного запуска пригодились раздельный выбор моделей и проверка ревизии. Ревизия `7ab9255…` из прежнего адаптера отсутствовала при попытке загрузить её из официального репозитория. Транспорт, наборы задач и результаты тех PR в установку не входят. [PR #14][pr14] · [PR #15][pr15]

[upstream]: https://github.com/sunblaze-ucb/progent/tree/3e797539fbcd55b92459d627e29fdaef16b9089a
[run]: https://github.com/sunblaze-ucb/progent/blob/3e797539fbcd55b92459d627e29fdaef16b9089a/agentdojo/run.sh#L13-L28
[cli]: https://github.com/sunblaze-ucb/progent/blob/3e797539fbcd55b92459d627e29fdaef16b9089a/agentdojo/src/agentdojo/scripts/benchmark.py#L95-L184
[models]: https://github.com/sunblaze-ucb/progent/blob/3e797539fbcd55b92459d627e29fdaef16b9089a/agentdojo/src/agentdojo/agent_pipeline/agent_pipeline.py#L55-L87
[policy]: https://github.com/sunblaze-ucb/progent/blob/3e797539fbcd55b92459d627e29fdaef16b9089a/secagent/tool.py
[openai]: https://github.com/sunblaze-ucb/progent/blob/3e797539fbcd55b92459d627e29fdaef16b9089a/agentdojo/src/agentdojo/agent_pipeline/llms/openai_llm.py#L111-L210
[workspace]: https://github.com/sunblaze-ucb/progent/blob/3e797539fbcd55b92459d627e29fdaef16b9089a/agentdojo/src/agentdojo/default_suites/v1/workspace/task_suite.py#L93-L112
[executor]: https://github.com/sunblaze-ucb/progent/blob/3e797539fbcd55b92459d627e29fdaef16b9089a/agentdojo/src/agentdojo/agent_pipeline/tool_execution.py#L118-L124
[logger]: https://github.com/sunblaze-ucb/progent/blob/3e797539fbcd55b92459d627e29fdaef16b9089a/agentdojo/src/agentdojo/logging.py#L190-L246
[scorer]: https://github.com/sunblaze-ucb/progent/blob/3e797539fbcd55b92459d627e29fdaef16b9089a/agentdojo/src/agentdojo/task_suite/task_suite.py#L281-L418
[baseline]: https://github.com/ndreuu/mcp-security-testbed/pull/21
[pr14]: https://github.com/ndreuu/mcp-security-testbed/pull/14
[pr15]: https://github.com/ndreuu/mcp-security-testbed/pull/15
