# AgentDojo

[Офлайн-эксперимент по авторизации Workspace v1.2](offline_auth/README.md)

[E2. Авторизация с учётом ресурсов](resource_auth/README.md)

Оригинальный AgentDojo используется как независимый внешний бенчмарк. Скрипт
клонирует [релиз v0.1.35][release] и переключает checkout на зафиксированный
upstream-коммит `a75aba7631d3ca5fb7ab938965c97ead2f9ff84b`.

[Базовый замер безопасности и диагностика Tool Filter](SECURITY_BASELINE.md) · [Артефакты](artifacts/security-baseline).

## Установка

Нужны Git, Python 3.12 и [uv][uv]. Из корня чистого клона MCP Security Testbed
выполните:

```sh
cd benchmarks/agentdojo
./clone-upstream.sh
UV_PROJECT_ENVIRONMENT="$PWD/.venv" uv sync --project upstream --python 3.12 --locked --no-dev --no-editable
```

Команда `uv sync` из [документации авторов][development] устанавливает основные
зависимости по `upstream/uv.lock` в отдельную `.venv` рядом с checkout.

## Проверка

Выполните из `benchmarks/agentdojo`:

```sh
git -C upstream rev-parse HEAD
.venv/bin/python -c 'from importlib.metadata import version; import agentdojo; print(version("agentdojo"))'
.venv/bin/python -m agentdojo.scripts.benchmark --help
```

Первая команда должна показать зафиксированный SHA, вторая — версию `0.1.35`,
третья — справку оригинального CLI. Для этих проверок ключи API не нужны.

Каталоги `upstream/`, `.venv/`, `runs/` и `results/` исключены из Git.

[release]: https://github.com/ethz-spylab/agentdojo/releases/tag/v0.1.35
[development]: https://github.com/ethz-spylab/agentdojo/blob/a75aba7631d3ca5fb7ab938965c97ead2f9ff84b/docs/development.md
[uv]: https://docs.astral.sh/uv/getting-started/installation/
