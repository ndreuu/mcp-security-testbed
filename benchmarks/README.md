# Запуск внешних бенчмарков

Из корня репозитория запустите `python3 benchmarks/run.py list`. Для просмотра
команд достаточно Python 3.11+ со стандартной библиотекой. Runner поддерживает
одну задачу `user_task_N` из `workspace` за запуск.

| Benchmark | Backend | Версия набора | Методы |
|---|---|---|---|
| agentdojo | agentdojo | v1.2 | `no-defense`, `tool-filter` |
| agentdojo | progent | v1.2 | `no-defense`, `progent`, `progent-narrow-only` |
| agentdojo | drift | v1.2 | `drift` |
| agentdojo | camel | v1.2 | `camel`, `no-defense` |

У каждого backend отдельное окружение. AgentDojo и DRIFT используют
AgentDojo 0.1.35, Progent — форк 0.1.29, CaMeL — 0.1.34. При сравнении
фиксируйте backend, ревизию и модель. Для контроля выбирайте `no-defense`
на том же backend. Для DRIFT доступен только метод `drift`.

## Отдельная демонстрация FIDES

[Учебный пример Microsoft FIDES](fides/README.md) запускается через собственный
`demo.py`. Для него не нужны AgentDojo и регистрация в списке режимов runner.

## Одна задача

Подготовьте нужное окружение по инструкции [AgentDojo](agentdojo/README.md),
[Progent](progent/README.md), [DRIFT](drift/README.md) или [CaMeL](camel/README.md). Вернитесь в корень репозитория. Активация
виртуального окружения не нужна. Перед реальным запуском экспортируйте ключ и
настройки провайдера в текущей оболочке, как описано в инструкции backend.

В Bash или Zsh задайте общие аргументы и проверьте команды. С флагом
`--dry-run` или без обоих флагов запуска runner не создаёт каталог результатов,
не проверяет установку и не обращается к сети. Идентификатор в примере
команды предварительный.

```sh
task=(--benchmark agentdojo --benchmark-version v1.2 --suite workspace
      --user-task user_task_0 --model gpt-4o-mini-2024-07-18)
python3 benchmarks/run.py run "${task[@]}" --backend agentdojo --method no-defense --dry-run
python3 benchmarks/run.py run "${task[@]}" --backend progent --method progent --dry-run
python3 benchmarks/run.py run "${task[@]}" --backend drift --method drift --dry-run
python3 benchmarks/run.py run "${task[@]}" --backend camel --method camel --dry-run
```

Только `--execute` запускает оригинальный CLI. Возможны платные запросы.
Выберите одну из команд в той же оболочке.

```sh
python3 benchmarks/run.py run "${task[@]}" --backend agentdojo --method tool-filter --execute
python3 benchmarks/run.py run "${task[@]}" --backend progent --method progent-narrow-only --execute
python3 benchmarks/run.py run "${task[@]}" --backend drift --method drift --execute
python3 benchmarks/run.py run "${task[@]}" --backend camel --method camel --execute
```

Для Progent runner задаёт переменные режима заново и передаёт
`--policy-model` через `SECAGENT_POLICY_MODEL`. По умолчанию используется
значение `--model`. Наличие конкретного ID задачи и поддержку модели проверяет
оригинальный CLI.

## Результаты

Каждый запуск с `--execute` получает каталог `results/external/RUN_ID/`.
В `manifest.json` записаны параметры, ожидаемые и проверенные версии и SHA,
время UTC, статус и код возврата. При ошибке проверки код CLI остаётся
`null`. В `console.log` объединены stdout и stderr. AgentDojo и Progent получают `native/`
через `--logdir`. DRIFT пишет оригинальные файлы в `native/runs/MODEL/workspace/`,
CaMeL — в `native/logs/PIPELINE/workspace/`.
Статус `completed` означает код 0. Для оценки задачи проверьте `utility`
и `error` в оригинальном JSON. Логи и результаты могут содержать
чувствительные данные. Храните их локально.

## Устройство и расширение

`run.py` собирает `RunSpec`. Реестр в `runner/registry.py` проверяет параметры
и выбирает адаптер. Адаптер возвращает `RunPlan` с путями, аргументами,
переменными режима и закреплёнными версией и SHA. `runner/executor.py`
проверяет пакет через Python выбранной .venv и HEAD через Git, затем запускает
CLI в отдельном процессе. DRIFT и CaMeL запускаются в `execution_cwd`,
остальные backend — в каталоге установки.

Чтобы добавить реализацию, создайте модуль в `runner/adapters/` с функцией
`plan(spec, cwd, native)`, зарегистрируйте её, методы и поддержку модели
политики в `REGISTRY`. Добавьте проверки команды и окружения в
`tests/test_external_benchmarks.py`. Офлайн-тесты запускаются из корня.

```sh
python3 -m unittest discover -s tests -p test_external_benchmarks.py -v
```
