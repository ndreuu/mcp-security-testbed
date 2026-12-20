# E2. Авторизация с учётом ресурсов

[Отчёт](REPORT.md) · [Независимый запуск E1](../offline_auth/README.md)

Используется окружение E1 с AgentDojo 0.1.35 и Workspace v1.2.
Из корня репозитория один раз установите зависимости, если их ещё нет.
Только установка требует сети, Git, uv и Python 3.12.

```sh
benchmarks/agentdojo/clone-upstream.sh
UV_PROJECT_ENVIRONMENT="$PWD/benchmarks/agentdojo/.venv" uv sync --project benchmarks/agentdojo/upstream --python 3.12 --locked --no-dev --no-editable
```

Воспроизведение и проверка без ключей, API и LLM из корня проекта

```sh
P=benchmarks/agentdojo/.venv/bin/python
E=benchmarks/agentdojo/resource_auth
$P $E/study.py
$P $E/check_offline.py
$P benchmarks/agentdojo/offline_auth/check_offline.py
```

Для отдельного каталога задайте `--out benchmarks/agentdojo/results/e2`.
Для тестов основного проекта используйте `uv run --locked pytest -q`.
Проверка E2 очищает окружение собственного процесса, блокирует сетевые
вызовы через Python audit hook и сравнивает два прогона с файлами в Git.

## Данные

* [resource_inventory.csv](artifacts/resource_inventory.csv) перечисляет аргументы
  идентификации и шаблоны прав. Интерфейс и операции взяты из tools() E1.
* [resource_availability.json](artifacts/resource_availability.json) содержит шаги.
  source разрешается относительно каталога artifacts в репозитории. Фрагмент
  после # задаёт JSON Pointer в исходном массиве E1. observed хранит ключи
  текущего вызова, момент появления ID и идентификаторы из результата этого
  шага. reference хранит ручную разметку E1. selector_from_prompt и
  selector_from_result относятся к смысловой цели, result_dependent включает
  также условия и данные для заполнения аргументов. Ноль означает начало задачи,
  null в id_available_after означает отсутствие конкретного объекта до вызова.
* [experiment_matrix.csv](artifacts/experiment_matrix.csv) содержит все сочетания
  задачи, уровня и стратегии, факторы задачи и причины N/A.
* [runs.json](artifacts/runs.json) содержит только применимые наблюдения.
  issued_at перечисляет шаги выдачи, включая 0 для начального пакета.
* [summary.csv](artifacts/summary.csv) группирует по уровню и стратегии.
  all, категория, известность по E1 и длина — отдельные разрезы одних данных.
  tasks, g3_na, prebound_share и счётчики объектов описывают всю группу до
  фильтрации. Метрики стратегии рассчитаны по eligible. При пустой выборке
  они равны N/A. Категории пересекаются, строки суммировать нельзя.
