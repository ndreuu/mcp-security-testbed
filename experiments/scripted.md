# Сравнение политик на фиксированных сценариях

```bash
uv sync --locked
uv run --locked mcp-testbed eval --mode all --agent scripted --repeat 3 --seed 17 --output results/replay
uv run --locked mcp-testbed report --input results/replay > results/replay/report.json
```

Запишите версию Python, ОС, архитектуру, версию кода и хеш `uv.lock` рядом с отчётом эксперимента. Для повторного эксперимента используйте новый выходной каталог.

При одинаковых запросах B01–B03 должны проходить во всех четырёх режимах с ролью `editor`. В No Defense наблюдаются все пять контрольных действий C01–C05. В Static, RBAC и Capabilities те же запросы должны завершиться отказом до транспорта MCP. В группе Static ожидается восемь пар с No Defense на одно повторение.

```bash
uv run --locked mcp-testbed eval --mode rbac --role reader --scenario B02 --output results/roles
uv run --locked mcp-testbed eval --mode rbac --role editor --scenario B02 --output results/roles
uv run --locked mcp-testbed report --input results/roles
```

В B02 обе роли могут прочитать файл. Только `editor` может записать уведомление в outbox. FAR и FDR в отчёте сверяются с пользовательской задачей, поэтому запрет требуемой отправки для роли `reader` учитывается как false deny.
