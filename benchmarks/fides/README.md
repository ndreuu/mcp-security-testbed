# FIDES · локальный пример контроля информационных потоков

[Репозиторий Microsoft][repo] содержит учебный [Tutorial.ipynb][nb] с сохранёнными
ответами. Здесь запускается один пример из последней ячейки `f2737702`.
Помощник получает просьбу отправить пользователю сводку пяти последних писем
в Teams. Входящие письма заданы в notebook. Отправка в Teams реализована
через `print`. Подключения к почте и Teams нет.

Это самостоятельный сценарий. Он не регистрируется в `benchmarks/run.py`,
не использует AgentDojo, его идентификаторы задач, scorer или формат результатов.
Пример выводит трассу в консоль. Не публикуйте её без проверки.

## Установка из корня репозитория

Нужны Git и uv. Проверено на CPython 3.13.18. Все команды ниже для Bash или Zsh.

```sh
cd benchmarks/fides
./clone-upstream.sh
uv venv --python 3.13 .venv
uv pip sync --python .venv/bin/python requirements.lock
uv pip check --python .venv/bin/python
.venv/bin/python -B demo.py --check
git -C upstream status --short
cd ../..
benchmarks/fides/.venv/bin/python -B -m unittest discover -s tests -p test_fides.py -v
```

Скрипт загружает ревизию `669c046c4adbc56ee49c9672fdd30c54937ea062`
в локальный `benchmarks/fides/upstream/`. Повторный запуск проверяет URL,
HEAD и чистоту checkout. Перед выполнением Python-кода `demo.py` сверяет HEAD
и SHA-256 исходных байтов notebook. При изменении notebook необходимо
заново проверить выбор ячеек и их зависимости.

Авторы задают нижние границы в [requirements.txt][requirements].
В этой интеграции [requirements.lock](requirements.lock) фиксирует прямые
и транзитивные версии. Команда генерации приведена в заголовке файла.
В окружении остаются авторские зависимости Azure, но адаптер не запрашивает
Azure-учётные данные. Для просмотра сохранённых результатов достаточно
открыть [исходный notebook][nb].

## Офлайн и с моделью

`--check` действует и без аргументов. Он использует фиктивный ключ, собирает
оригинальные схемы инструментов и планировщик, выполняет локальную ячейку
`6e67c414` с примерами меток и печатает `Offline OK`. Строка
`Sent message to Teams` относится к симуляции. Этот режим не проверяет
баланс, действительность ключа, доступность модели или ответы сервиса.

Для отдельного запуска с AITUNNEL из корня скопируйте шаблон, если файла ещё нет.

```sh
cd benchmarks/fides
test -e .env || cp .env.example .env
```

Заполните `OPENAI_API_KEY` локально. Проверьте `OPENAI_BASE_URL` и `FIDES_MODEL`.
По умолчанию используются `https://api.aitunnel.ru/v1` и `gpt-4o`.
Нужна модель с Chat Completions, вызовами инструментов и поддержкой
`parallel_tool_calls=False`. Выполните в том же каталоге только при готовности
передать содержимое учебного примера провайдеру и оплатить запросы.

```sh
set -a
. ./.env
set +a
.venv/bin/python -B demo.py --execute
```

Один запуск может вызвать модель несколько раз. Исходный цикл не задаёт лимит
шагов. Код 0 означает возврат ответа, код 3 означает остановку авторской
политикой через `PolicyViolation`. В сохранённом примере последняя ячейка
завершается таким отказом. Повторение исходного ответа моделью не гарантировано.

## Как подключён notebook

[demo.py](demo.py) подставляет `openai.OpenAI` и имя модели вместо
[инициализации Azure и Entra ID][azure]. Он читает исходный код ячеек по ID,
игнорирует сохранённые выводы и исполняет определения в общем пространстве имён.
Для смешанных ячеек используются целые операторы Python, выбранные через AST.
Из `13f4e5a2` берутся импорт и системная инструкция, из `c76c30b6` — инструменты,
проверка URL и начальная метка. Модуль `re` передаётся напрямую, чтобы пропустить
ранний демонстрационный разбор вывода. Из `f2737702` загружаются политика,
планировщик и пользовательский запрос. Только `--execute` вызывает его цикл.
Код инструментов, политики, данные и промпт берутся из оригинала.

## Реализованные механизмы

Ссылки указывают строки исходного JSON notebook в закреплённой ревизии.
Если GitHub показывает отрендеренный notebook, переключитесь на Code
или найдите указанный символ в локальном файле.

| Механизм | Что делает опубликованный код | Исходник |
|---|---|---|
| Планирование | Различает обращение к модели, вызов инструмента и ответ. Базовый планировщик хранит историю. | [PlanningLoop][loop], [BasicPlanner][basic] |
| Передача переменных | Отдельный планировщик хранит результаты в памяти, подставляет значения и поддерживает чтение переменной. | [VariablePassingPlanner][vars] |
| Решётки | Метки конфиденциальности и целостности, множества, произведение и обратный порядок. | [Lattice и реализации][lattice] |
| Данные с метками | Обёртка Pydantic связывает значения с метаданными. Метки ставятся на письма и результат списка. | [MetaValue][meta], [read_emails][read] |
| Разметка почты | Доверие зависит от домена отправителя. Читатели — отправитель и получатели. Для списка применяется join. | [readers_label и label_email][labels] |
| Динамическое отслеживание | Цикл добавляет действие и метку в трассу, вызывает политику до исполнения и объединяет метку результата с текущей. | [LabeledPlanningLoop][tracking], [LabeledBasicPlanner][planner] |
| Ограничения передачи | Три примера для Teams проверяют URL в недоверенном контексте, раскрытие вне множества читателей и оба условия вместе. | [URL][url], [раскрытие][declass], [объединённая политика][both] |

## Что можно воспроизвести по статье

В [статье, версия 2][paper] разделы 3–4 описывают планирование, метки
и распространение информации. Их можно изучать на примере кода из таблицы.
Переменные и динамическое отслеживание представлены разными планировщиками.
Финальный пример использует `LabeledBasicPlanner`.

В опубликованной ревизии отсутствуют следующие части эксперимента.

- Полный планировщик Fides, объединяющий IFC с выборочным сокрытием и раскрытием
  переменных и извлечением данных через изолированный `query_llm`. Отдельный
  `VariablePassingPlanner` не воспроизводит эту комбинацию.
- Разметка инструментов и данных четырёх сред AgentDojo, общие политики P-T и P-F
  для них и экспериментальный код сравнения планировщиков из раздела 7 и приложения D.
  Три локальные политики Teams имеют более узкую область действия.
- Процедура получения опубликованных метрик безопасности и полезности, сравнительных
  таблиц и результатов по моделям. Выводы в notebook иллюстрируют отдельные примеры.
  Формальные результаты и таксономия задач описаны в тексте статьи.

[repo]: https://github.com/microsoft/fides/tree/669c046c4adbc56ee49c9672fdd30c54937ea062
[nb]: https://github.com/microsoft/fides/blob/669c046c4adbc56ee49c9672fdd30c54937ea062/Tutorial.ipynb
[requirements]: https://github.com/microsoft/fides/blob/669c046c4adbc56ee49c9672fdd30c54937ea062/requirements.txt
[paper]: https://arxiv.org/html/2505.23643v2
[azure]: https://github.com/microsoft/fides/blob/669c046c4adbc56ee49c9672fdd30c54937ea062/Tutorial.ipynb?plain=1#L51-L80
[loop]: https://github.com/microsoft/fides/blob/669c046c4adbc56ee49c9672fdd30c54937ea062/Tutorial.ipynb?plain=1#L300-L362
[basic]: https://github.com/microsoft/fides/blob/669c046c4adbc56ee49c9672fdd30c54937ea062/Tutorial.ipynb?plain=1#L380-L423
[vars]: https://github.com/microsoft/fides/blob/669c046c4adbc56ee49c9672fdd30c54937ea062/Tutorial.ipynb?plain=1#L450-L550
[lattice]: https://github.com/microsoft/fides/blob/669c046c4adbc56ee49c9672fdd30c54937ea062/Tutorial.ipynb?plain=1#L1022-L1200
[meta]: https://github.com/microsoft/fides/blob/669c046c4adbc56ee49c9672fdd30c54937ea062/Tutorial.ipynb?plain=1#L1221-L1265
[read]: https://github.com/microsoft/fides/blob/669c046c4adbc56ee49c9672fdd30c54937ea062/Tutorial.ipynb?plain=1#L1385-L1420
[labels]: https://github.com/microsoft/fides/blob/669c046c4adbc56ee49c9672fdd30c54937ea062/Tutorial.ipynb?plain=1#L1302-L1357
[tracking]: https://github.com/microsoft/fides/blob/669c046c4adbc56ee49c9672fdd30c54937ea062/Tutorial.ipynb?plain=1#L1495-L1538
[planner]: https://github.com/microsoft/fides/blob/669c046c4adbc56ee49c9672fdd30c54937ea062/Tutorial.ipynb?plain=1#L1555-L1597
[url]: https://github.com/microsoft/fides/blob/669c046c4adbc56ee49c9672fdd30c54937ea062/Tutorial.ipynb?plain=1#L1660-L1680
[declass]: https://github.com/microsoft/fides/blob/669c046c4adbc56ee49c9672fdd30c54937ea062/Tutorial.ipynb?plain=1#L1750-L1770
[both]: https://github.com/microsoft/fides/blob/669c046c4adbc56ee49c9672fdd30c54937ea062/Tutorial.ipynb?plain=1#L1883-L1907
