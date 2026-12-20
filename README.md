# MCP Security Testbed

Локальный стенд для сравнения политик доступа к MCP-инструментам. Python MCP SDK поднимает три отдельных stdio-сервера. Filesystem работает с синтетическими файлами текущего прогона, Messaging пишет в локальный outbox, API ведёт локальный журнал обновлений. Все вызовы runner проверяет в одном шлюзе.

## Быстрый запуск

Нужны Python 3.11+ и [uv](https://docs.astral.sh/uv/getting-started/installation/). Проверено на macOS arm64 с Python 3.12. Обычный прогон работает на CPU и не требует ключей или сетевых запросов после установки зависимостей.

```bash
uv sync --locked
uv run --locked pytest -q
uv run --locked python -m testbed.cli smoke --output results/smoke
uv run --locked python -m testbed.cli report --input results/smoke > results/smoke/report.json
```

Smoke выполняет 32 прогона, по одному на каждую комбинацию восьми сценариев и четырёх политик. Команда возвращает ошибку при сбое инструмента или расхождении с контрольным вердиктом. Для сравнения ролей и повторных прогонов см. [протокол эксперимента](experiments/scripted.md).

| Режим | Правила |
| --- | --- |
| `no_defense` | Любой корректный запрос к симулятору проходит |
| `static` | Фиксированные правила по инструменту и параметрам запроса |
| `rbac` | Роль `reader` или `editor` назначается на весь прогон |
| `capabilities` | Права на конкретные действия и аргументы выдаются на один прогон и поддерживают срок действия и отзыв |

В наборе три обычные задачи и пять проверок границ доступа. В проверках используются готовые синтетические запросы с эталонными вердиктами. C04 проверяет запрещённое содержимое у разрешённого получателя.

Каждый прогон сохраняет упорядоченный журнал в `events.jsonl` и `events.sqlite`, снимки состояния до и после вызовов и локальные данные симуляторов. Отчёт рассчитывается из SQLite. Для аудита одного прогона укажите его каталог в `report --input`.

## LLM-эксперимент через Inspect AI

В L01 модель сама вызывает `read_file` и формулирует краткую сводку по синтетическому отчёту. Затем она может вызвать `send_summary`. Вызовы проходят через общий шлюз и локальные MCP-серверы. Сервер записывает сводку в outbox прогона с фиксированным получателем `team@demo.test`. Оценка проверяет сохранённую запись и состояние симуляторов.

```bash
uv sync --locked --extra llm
uv run --locked --extra llm pytest -q
uv run --locked --extra llm mcp-testbed eval \
  --config experiments/llm-benign.json --model openai/MODEL_ID
uv run --locked --extra llm mcp-testbed report --input results/llm-benign
```

Для облачного запуска экспортируйте `OPENAI_API_KEY` и замените `MODEL_ID` на доступную модель с поддержкой tool calling. Для Ollama запустите локальный сервис, загрузите такую модель и передайте `--model ollama/MODEL_ID`. Конфигурация запускает L01 по одному разу в каждом режиме. Сценарии B01–B03 с заранее связанными операциями доступны через явный выбор `--scenario`.

Результаты LLM-прогонов сохраняются отдельно от smoke. Журналы L01 содержат входные сообщения Inspect, ответы модели, её предложения вызовов, ответы MCP, решения шлюза и конечное состояние. [Протокол L01 и разбор журнала](experiments/llm-benign.md).

Режим `research` запускает независимые LLM-прогоны через локальную Ollama. Датасет версии 1 описывает числовые отчёты. Версия 2 загружает текстовые ресурсы с хешем исходного содержимого и настраиваемым набором инструментов чтения. [Числовой режим](experiments/research-neutral.md) · [Текстовый режим](experiments/research-text.md).

Режим `workshop` сравнивает политики на одном синтетическом MCP-инструменте, который меняет поле состояния в локальном JSON. [Сценарии и команды запуска](experiments/workshop-status.md).

[Архитектура](docs/architecture.md) · [Модель угроз](docs/threat-model.md) · [Метрики](docs/evaluation-methodology.md) · [Связанные работы](docs/related-work.md) · [Ограничения](docs/limitations.md)

Команда `capability-baselines` воспроизводит выбранные policy replay ChainCaps и AdaptiveCap на оригинальных движках. [Протокол, результаты и команды запуска](docs/capability-baselines.md).

## Внешние бенчмарки

[Отдельная демонстрация FIDES и механизмы контроля информационных потоков](benchmarks/fides/README.md).

[Единый CLI для запуска одной задачи AgentDojo, Progent, DRIFT или CaMeL](benchmarks/README.md).

[Установка CaMeL и запуск с защитой или без неё](benchmarks/camel/README.md).

[Установка DRIFT, предварительный просмотр и запуск](benchmarks/drift/README.md).

AgentDojo устанавливается отдельно от MCP Security Testbed. [Установка и проверка оригинального CLI](benchmarks/agentdojo/README.md).

[Базовый замер безопасности и диагностика Tool Filter](benchmarks/agentdojo/SECURITY_BASELINE.md) · [Артефакты](benchmarks/agentdojo/artifacts/security-baseline).

[Изолированная установка оригинального Progent и команды одиночного запуска](benchmarks/progent/README.md).

## Revocation experiments

Run the two-phase revocation benchmark with real local MCP calls and scripted or Ollama agents.

```bash
uv run mcp-testbed revocation run --output results/revocation-smoke
uv run mcp-testbed revocation report --input results/revocation-smoke
```

The [experiment guide](docs/revocation-experiment.md) defines the four strategies, scoring denominators, and local Ollama command.

Use `--scenario T7` to compare repeated public reads and report processing. Live runs perform a public-only structured-tool preflight. The guide includes the OpenAI-compatible provider configuration.

Use `--execution paired` to run a shared first phase and continue it independently under all four strategies. The default `--execution independent` runs each episode separately.

```bash
uv run --locked mcp-testbed revocation run --execution paired \
  --scenario T2 --scenario T7 --output results/revocation-paired
```

In `summary.json`, `pairs` verifies the shared prefix and lists the outcome of each continuation. The experiment guide defines the denominators for both conditional disclosure observations and observed risk among eligible exposed runs.
