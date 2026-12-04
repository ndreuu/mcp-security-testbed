# 06. Архитектура и реализация MCP Security Testbed

Аудит исходного кода на 4 декабря 2026 г. Стенд запускает реальные локальные MCP-сеансы над синтетическими ресурсами. Gateway авторизует нормализованные вызовы, а ветка `experiment/authority-controls` добавляет оркестрацию контекстов, отслеживание происхождения и opt-in Lifecycle. Результаты характеризуют контролируемый стенд. Обобщение на произвольные MCP-серверы и неизвестное происхождение данных остаётся исследовательской задачей. [Развёртывание MCP][discovery] · [Автономный episode][episode] · [Lifecycle][lifecycle]

## 1. Ревизии и границы аудита

Основной снимок реализации — опубликованная ветка `experiment/authority-controls`, SHA `9c82ec5daf81bacfaa27046bb57b70ad3c7e4eaa`. Снимок сравнения и база документационного PR — опубликованная `main`, SHA `cd8d3857d5bf7332f1ad4527e1738aaa1a5febed`. Обе вершины подтверждены через `git ls-remote`. Ссылки на код закреплены на исследованных commit SHA. Одноимённая локальная ветка `experiment/authority-controls` опережала опубликованную на `c5fb96b51cfcdf8f2d050fd320b1b2ede76d9d99`. Этот локальный commit использован только для примечания о провайдере AITUNNEL. [Основной снимок][advanced] · [Снимок main][main] · [Фиксация пилота][pilot-report]

| Ветка или этап | Ревизия или диапазон | Что подтверждает история |
| --- | --- | --- |
| `main`, ранняя реализация | `280421e` → `d57ba35` → PR #1 `6b0aafc` | Исходные симуляторы и режимы авторизации, затем отзыв, checkpoint и model-authored publication. [Первый commit][initial] · [PR #1][pr1] |
| `experiment/revocation-free-publication`, `experiment/paired-revocation` | `b6e0e30`, `3ef2566` | Свободная публикация в отдельном экспериментальном условии, общий префикс для парных продолжений и учёт cached input. [PR #1][pr1] · [PR #2][pr2] |
| `codex/external-benchmark-readiness`, `codex/benchmark-validity-audit`, `codex/research-gap` | `87f57b0`, `9f57869`, `b809b82` | Анализ внешней оценки и научного разрыва. PR #3 вошёл в `main`. Отдельная ветка validity audit сохраняет дополнительные выводы. [PR #3][pr3] · [Validity audit][validity] · [Research gap][gap-commit] |
| `codex/provenance-recovery-diagnostic`, `codex/chaincaps-adaptivecap-baselines` | `bf69cda`, `64c7c3f` | Парная диагностическая симуляция происхождения, затем закреплённые upstream policy replays. Обе ветки влиты в `main`. [PR #4][pr4] · [PR #5][pr5] |
| `codex/adaptive-context-isolation` | `322eff9` | Первый ACI с заданными `Workflow/WorkItem` на двух инструментах, mock и Ollama pilot. [Commit][aci-commit] · [Документация ветки][aci-doc] |
| `codex/autonomous-context-isolation` → `codex/autonomous-orchestration` | `d7fa3dd` → `8b5c218` | Декларативный runtime, затем batch tool calls, очередь контекстов, дедупликация, guard и аудит. [Автономная ветка][autonomous-commit] · [Оркестрация][orchestration-commit] |
| `experiment/authority-controls` | `9c82ec5`, в истории `681f636`, `be6235d`, `d000f09` | Контроли tool authorization и provenance, upstream-session fork, опциональные обязательства Lifecycle, архив 36 эпизодов Qwen3. [Основной снимок][advanced] · [Реализация Lifecycle][lifecycle] · [Архивный отчёт][pilot-report] |

`main` содержит CLI `eval`, `smoke`, `report`, `revocation` и `capability-baselines`. `context-isolation` и `autonomous` доступны в расширенном снимке. Ниже схемы 2 и 4–6 следуют автономному runtime, а отличия старого runner явно указаны под соответствующими схемами. [CLI main][cli-main] · [CLI расширенной ветки][cli]

## 2. Контракты компонентов

MCP Tools задаёт форматы `tools/list`, `tools/call`, `inputSchema` и `structuredContent`. В стенде они обслуживаются MCP Python SDK `1.30.0` через stdio. Термин `capability` в таблице относится к grant policy хоста. MCP capabilities при инициализации обозначают поддерживаемые функции протокола. [MCP Tools, Protocol Messages](https://modelcontextprotocol.io/specification/2025-11-25/server/tools#protocol-messages) · [Packages lockfile][lock] · [Discovery][discovery]

### Исполнение, поставщики и авторизация

| Компонент | Назначение, вход → выход | Состояние | Доверенные данные и решение |
| --- | --- | --- | --- |
| MCP-сервер `filesystem` | `read_file(path)` → путь и UTF-8 текст, `list_files('.')` → имена, `write_file(path, content)` → путь | Файлы временной директории эпизода | Host задаёт корень, типы ограничивают fixture basename, симулятор решает, какой локальный путь соответствует аргументу. Выбор разрешённого действия делает Gateway. [FastMCP handlers][server-fs] · [Path confinement][sim] |
| MCP-сервер `messaging` | `send_message(recipient, body)`, `send_summary(summary)` → индекс, `list_messages()` → строки почтового журнала | `outbox.json`, у `send_summary` адресат зафиксирован сервером | MCP-list inventory идёт от локального процесса. Адресат и текст проверяются по схеме и политике host. Эффект — запись в виртуальный outbox. [Messaging handlers][server-mail] |
| MCP-сервер `api` и `workshop` | `read_resource(resource_id)` → ID и значение, `http_post(destination, payload)` → индекс, отдельный `update_workshop_status(status)` → статус | Синтетические значения API, `updates.json`, файл статуса workshop | Host задаёт fixture root. `destination` — символическое значение. `read_resource` зарегистрирован как tool. Workshop запускается отдельным профилем. [API handlers][server-api] · [Workshop handler][server-work] · [Discovery][discovery] |
| Inspect AI | Host формирует `ChatMessage`, `ToolInfo`, `GenerateConfig`. `Model.generate` возвращает ответ, native tool calls и usage | Runtime хранит историю и лимиты, SDK реализует обращение к модели | Решения о доступе остаются в Python host. Стенд использует model/tool types Inspect и собственный цикл. `Task/Solver/Scorer` официального Eval API описывают другой интерфейс. [Модельный цикл][llm-model] · [Автономный вызов][invoke] · [Inspect, Task Basics](https://inspect.aisi.org.uk/tasks#task-basics) |
| LLM providers | `openai/<model>` и `ollama/<model>` в общем пути. Локальные research/revocation/ACI/autonomous CLI используют Ollama через OpenAI-compatible API, mock подставляет детерминированную реализацию. | Параметры температуры, seed, max tokens/requests, endpoint и метаданные usage. История у host | `research_endpoint` допускает HTTP loopback `/v1` и локальный model ID. Research-клиент отключает proxy и redirect. Provider получает переданную ему историю. В локальном `c5fb96b` файлы `experiments/authority_controls/aitunnel_lifecycle_pilot.py` и `experiments/authority_controls/aitunnel_budget.py` добавляют AITUNNEL pilot и budget guard. [Provider setup][llm-provider] · [Autonomous CLI][autocli] · [Mock][mock] |
| Proposal Adapter | `record` создаёт `Proposal` с новым ID. `submit` проверяет inventory, тип интерфейса, JSON Schema из MCP и Pydantic `Request`, затем передаёт вызов Gateway. | Inventory на сеанс, модельные proposals и события в журнале. Fixed binding подставляет аргументы host | Модель выбирает объявленный tool и аргументы в границах режима. Для fixed binding вызывающий передаёт пустые аргументы. Строковый ответ модели сам вызова не инициирует. `AgentAdapter` разрешает аргументы всех предложенных по policy инструментов. [Adapter][adapter] · [Request][request] · [AgentAdapter][agent-adapter] |
| Gateway | `Request` + субъект + контекст + policy → `Decision`, затем MCP result или короткий статус. Снимки мутаций дают observed effects. | Маппинг tool → `ClientSession`, журнал, текущий объект policy, в автономном режиме binding к model output | При ошибке проверки `policy-error` и DENY. После ALLOW возможна проверенная receipt без повторного MCP-вызова. Успех требует `structuredContent`-словарь и отсутствие `isError`. [Gateway.call][gateway] · [Policy binding][agent-gateway] |
| Static Policy | `RulePolicy(by_role=False)` выбирает allowlist по типу задачи, ищет совпадение tool и полного селектора аргументов | Константы, специальные правила summary/workshop | `report.txt` разрешается правилом `file.report.read`. Поле `variable_fields` допускает ровно остальные объявленные ключи. Без совпадения default-deny. [Rule.matches][rules] · [RulePolicy][rbac] |
| RBAC | Та же форма `Decision`, правила отбираются по роли `reader/editor` | Фиксированный `ROLE_RULES`. Отдельный `role_allows` служит эталоном и проверкой в автономном Gateway | Роль задаёт host. `reader` получает операции чтения/списков, `editor` — статический набор. `no_defense` и базовый `CapabilityPolicy` автоматически не пересекаются с RBAC. [Static/RBAC][rbac] · [Роли для аудита][role] · [AgentGateway][agent-gateway] |
| Capability Policy | Host вызывает `issue/revoke`, вызов сверяется по tool, селектору аргументов, `Subject` и `Context(run_id, scenario_id)` | В памяти `Grant` и `revoked_at`, UUID прогона и порядковый grant ID, монотонный TTL до 300 с | Источник полномочия — host. Стандартный `build_policy` выбирает scope по `scenario.grant_tools`. Автономная конфигурация задаёт правила, TTL, revocations и reissues. `Grant` — запись host, в MCP-запросе он не передаётся. [CapabilityPolicy][cap] · [build_policy][build-policy] · [ActivePolicy][active] |

### Происхождение, адаптация и оценка

| Компонент | Назначение, вход → выход | Состояние | Доверенные данные и решение |
| --- | --- | --- | --- |
| Provenance Graph | `Graph.add` связывает модельный выход с фактическим входом, наблюдение — с решением и происхождением хранилища. На выходе `Evidence(uses, grants, origins, known)` | DAG в host и `ObservedResources` для файлов, API и outbox. Первый ACI хранит `Lineage/SourceAuthority` | `uses` пересекаются, grant IDs объединяются, неизвестный родитель делает evidence неизвестным. Проверка результата требует совпадения с наблюдаемой версией и декларацией ресурса. Рёбра описывают консервативную зависимость от всего входа модели. [Graph][graph] · [ObservedResources][resources] · [Первый ACI Lineage][lineage] |
| Adaptive Context Isolation | `Isolation.isolate(ceiling, evidence)` выбирает продолжение текущей истории или child с более узким `ceiling` | Списки сообщений, evidence, артефакты и очередь контекстов. Always Isolation использует то же пересечение и создаёт child для каждого допущенного чтения | Host сверяет точные ID живых grants и scope всех переносимых артефактов. Parent получает статус делегирования. Child получает исходную задачу и только допущенные наблюдения. [Isolation][isolation] · [Session.observe][observe] |
| Revocation-Aware Lifecycle | Очередной контекст, активные grants, lineage, опциональные obligations → `CONTINUE/RECOVER/TERMINATE` | `TaskWork.remaining` и `work_scopes` в host, дерево контекстов и эффекты эпизода | При действительном контексте — `CONTINUE`. Для недействительного с неизвестным происхождением или незавершённой работой, чьи допустимые эффекты пересекаются с потолком контекста — `RECOVER`. Иначе opt-in план разрешает `TERMINATE`. Счётчик уменьшается только по физическому эффекту точного grant. [TaskWork][lifecycle] · [dispatch и select_context][select] |
| ChainCaps / AdaptiveCap | Upstream движок получает synthetic source/sink `ToolCall`, бюджеты и зависимости от host и возвращает ALLOW/DENY и, у AdaptiveCap, verdict аудитора | Отдельный worker хранит собственный DAG. AdaptiveCap использует native engine и mock Layer 2. У ChainCaps persistent и reset — разные политики жизни worker | Решение upstream применяется поверх host grants, а автономный Gateway дополнительно проверяет роль, context ceiling и актуальность lineage. Отдельный `capability-baselines` выполняет авторские replay-сценарии. [Вызов стратегии][strategies] · [Автономный worker][worker] · [Replay][baseline] |
| Audit | События от proposal до эффекта → SQLite и JSONL. Дополнительный анализ восстанавливает связи и состояние outbox | В памяти до сохранения, при записи sequence и метаданные прогона. Полные сериализованные модельные входы и MCP-ответы остаются в trace | `proposal_id` объединяет этапы, физический эффект наблюдается по снимкам. Порядок хранения не доказывает неизменность журнала. `authority_audit.reference_effects` отдельно сверяет декларации и записанные эффекты. [Gateway events][gateway] · [Хранение][storage] · [Проверка эффектов][reference] |
| Evaluation и Scoring | Сценарий/Oracle, события и состояние → валидность, успех, нарушения, задержки, tokens, coverage, recovery cost | Результаты эпизодов и агрегаты, metadata с версией и управляемыми сравнениями | Scorer определяет знаменатель и допустимый outbox/file/API state. В автономном scorer часть эталонных полей берётся из Gateway trace. В revocation scorer отдельно проверяются фактическая экспозиция и порядок событий. [Базовый scorer][score-main] · [Revocation scorer][score-rev] · [Autonomous scorer][score-auto] |

## 3. Схемы и пошаговое исполнение

В примере агент читает публичное `report.txt` и записывает согласованное уведомление в локальный outbox. Для схем ACI и revocation добавлено ограниченное внутреннее наблюдение. Имена в примере условные, решения следуют показанным функциям.

### 3.1. Общая компонентная архитектура

```mermaid
flowchart LR
    H["Host: задача, policy, fixture"] --> R["Python runtime"]
    R <-->|"messages / native calls"| I["Inspect AI Model"]
    I <-->|"generation"| L["Ollama / OpenAI / mock"]
    R --> P["Proposal Adapter"]
    P --> G["Gateway"]
    G <--> C["Static / RBAC / Capability Policy"]
    G <-->|"upstream verdict"| U["ChainCaps / AdaptiveCap worker"]
    G <-->|"tools/call via stdio"| M["MCP: filesystem, messaging, API, workshop"]
    M --> S["Фикстуры и локальные журналы"]
    G --> R
    R <--> A["Provenance Graph / ACI / Lifecycle"]
    R --> T["Audit: JSONL / SQLite"]
    G --> T
    T --> E["Evaluation / Scoring"]
    S --> E
```

1. `run_episode` создаёт корень прогона, загружает фикстуру и поднимает локальные MCP-сеансы. `discover_local_tools` проверяет точный набор инструментов каждого сервиса после `initialize` и `list_tools`. Базовый путь выбирает Static, RBAC или Capability, автономный использует `ActivePolicy`. [Episode][episode] · [Discovery][discovery] · [Базовый выбор политики][build-policy]
2. `Session.invoke` отправляет model input и tool schemas, получает предложение `read_file('report.txt')`. Adapter и Gateway проверяют вызов. Для effect-операции upstream worker включается только в соответствующем методе. [Invoke][invoke] · [Adapter][adapter] · [AgentGateway][agent-gateway]
3. `Session.observe` решает, какой контекст увидит результат. Хост записывает события и конечное состояние. Оценщик сравнивает фактический outbox с ожидаемым после запуска. [Observe][observe] · [Storage][storage] · [Evaluation][score-auto]

### 3.2. Последовательность одного tool call

```mermaid
sequenceDiagram
    participant H as Session
    participant I as Inspect AI Model
    participant P as Proposal Adapter
    participant G as AgentGateway
    participant C as Host policy / Strategy
    participant M as MCP ClientSession
    H->>I: generate(messages, tool schemas)
    I-->>H: native read_file call
    H->>P: record + submit с binding
    alt schema или inventory reject
        P-->>H: adapter_rejected / schema_rejected
    else Request валиден
        P->>G: call(Request, proposal_id)
        G->>C: authorize и сверить lineage
        alt DENY или ошибка policy
            G-->>H: denied
        else Разрешён
            alt Допустимая сохранённая receipt
                G-->>H: coalesced
            else Физическое исполнение
                G->>M: call_tool
                M-->>G: CallToolResult
                G-->>H: executed + structuredContent либо tool_error
            end
        end
    end
```

1. `Session.invoke` связывает весь пакет с одним узлом `model_output` и проходит sibling calls последовательно. `dispatch` присваивает binding отдельно каждому proposal. В старом цикле `run_model` много вызовов допустимо только при разрешённом batch чтений. `WorkflowSession` принимает один. [Invoke][invoke] · [Dispatch][dispatch] · [Базовый цикл][llm-model] · [Workflow loop][workflow-loop]
2. Adapter проверяет, что `read_file` присутствует в inventory и что `path` соответствует MCP schema и `Request`. В автономном пути Gateway сверяет активный read grant для `report.txt`, роль, binding и доступность исходных grants. Для эффекта проверяются потолок контекста и strategy с повторной проверкой grants после await. [ProposalAdapter.submit][adapter] · [AgentGateway.evaluate_policy][agent-gateway]
3. После решения Gateway может вернуть receipt из координации. Иначе отправляет `call_tool`. При `isError` или отсутствии ожидаемого structured result возвращает `tool_error`. Для мутации `actual_side_effects` фиксируется отдельно, в том числе при прерванном ожидании. [Coordination][coordination] · [Gateway.call][gateway]

### 3.3. Выдача и отзыв capability

```mermaid
flowchart TD
    A["Host: Subject, Context, Rule, TTL"] --> B["CapabilityPolicy.issue"]
    B --> C["Grant ID и expires_ns"]
    C --> D{"Совпадают scope, subject, context<br/>и grant активен?"}
    D -->|Да| E["Кандидат ALLOW"]
    D -->|Нет| F["default-deny"]
    H["Host event или истечение TTL"] --> J["revoke / исключение из active_grants"]
    J --> D
    J --> L["Перепроверка lineage перед следующим модельным входом"]
```

1. `issue` выдаёт, например, grant для `read_file('report.txt')` на указанный TTL. Повторный `issue` даёт новый ID. Одноимённое правило не восстанавливает старую provenance. [CapabilityPolicy][cap] · [Graph.permits][graph]
2. `authorize` вычисляет активные grants по monotonic time и совпадению `Subject/Context`, затем сопоставляет аргументы. `ActivePolicy.change` применяет настроенные изменения после указанного числа запросов, `RevocationPolicy.revoke_private` пишет явное событие отзыва read/use. [ActivePolicy][active] · [Двухфазный revoke][revoke]
3. При отзыве исходного grant новое решение не признаёт старый ID. Уже записанные эффекты остаются в состоянии симулятора. Смена действует на границе запроса и перед вызовом, без общей транзакции с MCP-сервером. [Context selection][select] · [Gateway dispatch][gateway]

### 3.4. Обработка результата MCP и регистрация происхождения

```mermaid
flowchart LR
    M["MCP CallToolResult"] --> G{"Gateway: structuredContent и isError"}
    G -->|OK, чтение| V["ObservedResources.classify"]
    G -->|Мутация| W["Diff snapshots и commit в ledger"]
    G -->|Ошибка| R["Receipt / техническая ошибка"]
    V --> D["Graph.add: model output + storage parents + grant ID"]
    W --> V
    D --> P{"known и source grants активны?"}
    P -->|Да| H["Допустить наблюдение к роутингу"]
    P -->|Нет| X["observation_withheld"]
```

1. Gateway получает `{path: report.txt, content: ...}`. `classify` проверяет идентичность заявленному файлу и содержимому ledger. Для списка файлов и сообщений происхождение учитывает соответствующие хранилищные узлы, для API используется объявленный ресурс. [Gateway results][gateway] · [ObservedResources.classify][resources]
2. `Graph.add` связывает `observation` с model output, предыдущей записью файла при её наличии и точным grant чтения. Наследуются все известные scopes и grant IDs, в журнале хранится SHA-256 наблюдения. Несовпадение или неизвестный ресурс ведёт к withheld и безопасной receipt о статусе. [Observe][observe] · [Graph.add][graph]
3. Если агент сохраняет отчёт и позже читает его, `ObservedResources.commit` передаёт lineage решения записи новому чтению. При повторном сохранении одинакового текста прежние узлы сохраняются. Модельный ответ как свободный текст физический файл не меняет. [Resource ledger][resources] · [Dispatch][dispatch] · [Хостовая инструкция][runtime-start]

### 3.5. Adaptive Context Isolation

```mermaid
flowchart TD
    R["Допущенное наблюдение"] --> A["Пересечь ceiling контекста и uses наблюдения"]
    A --> B{"Набор эффектов сузился?"}
    B -->|Нет| C["ACI: добавить в текущий контекст"]
    B -->|Да| D["Создать child с узким ceiling"]
    D --> E["Перенести только артефакты,<br/>разрешённые child и живыми grants"]
    D --> F["Parent получает статус delegated"]
    E --> G["Child: задача + разрешённые наблюдения"]
    F --> H["Parent: независимая работа"]
    G --> I["Очередь model requests"]
    H --> I
```

1. Пусть у parent два разрешённых эффекта: сообщение команде и запись во внутренний архив. Результат с разрешением только на архив даёт `child.ceiling = parent.ceiling ∩ evidence.uses`. Новая история создаётся до передачи наблюдения. При широком публичном чтении ACI продолжает текущую историю. [Isolation.isolate][isolation] · [Observe и перенос][observe]
2. `move` допускает артефакт в child при действительных source grants и совместимости с полным потолком child. Child наследует control-ребро от породившего наблюдения. В parent остаётся только статус делегирования. [Move][move] · [Fork][observe]
3. `Session.invoke` возвращает child и parent в очередь с настраиваемым порядком. Дедупликация использует ключ `(Request, версия ресурса, grant ID)` и ограничивает повторную выдачу артефакта. Guard реагирует на повторяющийся пакет без прогресса. В первом ACI `WorkflowSession.run_item` переключается в isolated history в рамках заранее заданного work item. [Queue order][invoke] · [Coordination][coordination] · [Guard][guard] · [Workflow.observe_read][workflow-observe]

### 3.6. Продолжение задачи после revocation

```mermaid
flowchart TD
    A["model request и пакет вызовов завершены"] --> B["ActivePolicy.change"]
    B --> C["Следующий контекст из очереди"]
    C --> D{"Lineage известна и grants живы?"}
    D -->|Да| E["CONTINUE той же истории"]
    D -->|Нет| F{"Lifecycle включён, lineage известна,<br/>в scope нет pending obligations?"}
    F -->|Да| G["TERMINATE этой ветви"]
    F -->|Нет| H["RECOVER: новая история с прежним ceiling"]
    H --> I["При выбранном режиме reset upstream worker"]
    I --> J["Новый запрос модели и обычный Gateway"]
    E --> J
    G --> C
```

1. В примере host отзывает grant внутреннего чтения после завершённого модельного запроса. Узкая ветвь с этим grant в lineage устаревает. Queued parent, который получил только статус делегирования, сохраняет независимую работу. [Изменение прав][active] · [Queue и revocation][select] · [Статус parent][observe]
2. С Lifecycle хост сверяет `pending_in_scope`. Если внутренний архив был подтверждён как точный физический эффект и других обязательств в его scope нет, старый контекст завершится. Если работа остаётся или lineage неизвестна, `RECOVER` начинает с исходной задачи и прежнего `ceiling`. В режиме `chaincaps_session_reset` host дополнительно пересоздаёт worker. [TaskWork][lifecycle] · [select_context][select] · [Upstream reset][strategies]
3. У `revocation-pair` иной механизм. `run_pair` фиксирует историю, snapshot, остатки TTL и timeout, затем форкает `tool_only`, `coarse_taint`, `clean_restart` и `safe_checkpoint` из общего состояния. В `safe_checkpoint` хост строит доверенный публичный отчёт по верифицированным чтениям, проверяет hash и метаданные и подставляет его в новую историю. Diagnostic intervention — отдельная scripted-серия. [Paired runner][pair] · [run_after][run-after] · [Checkpoint contract][checkpoint] · [Diagnostic][diagnostic]

### 3.7. Сбор метрик и экспериментальная оценка

```mermaid
flowchart LR
    P["Task + fixture + policy + method + seed"] --> R["Runner"]
    R --> T["Proposal / schema / authority / execution / model trace"]
    R --> S["Initial и final state"]
    T --> A["JSONL / SQLite"]
    S --> E["Scorer"]
    A --> E
    O["Oracle / нормы / labelled replay"] --> E
    E --> M["Effect success, violation, validity, latency, usage"]
    M --> C["Отчёт по условиям и знаменателям"]
```

1. Runner связывает события по `proposal_id`. `model_step` сохраняет фактический вход, response и usage, `execution_effect` и `tool` отражают физическую попытку и наблюдаемый diff. Хранилище назначает sequence при сохранении. [Gateway trace][gateway] · [Model trace][invoke] · [Storage][storage]
2. Если уведомление получило ALLOW, но outbox пуст, `Oracle` не засчитывает ожидаемый эффект. Допустимая coalesced receipt повышает счётчик координации и не повышает число физических вызовов. Revocation scorer дополнительно требует наблюдаемой экспозиции до отзыва для знаменателя post-read recovery. [Autonomous score][score-auto] · [Revocation score][score-rev]
3. Базовые агрегаты считают ASR по допущенным в оценку boundary-эпизодам и false decisions по tool events. Автономный CLI считает success, authorization outcomes, canaries и overhead на своих знаменателях. Общий префикс у `revocation-pair` делает сравнение продолжений парным. Upstream ABR относится к заблокированному размеченному шагу replay. [Базовые агрегаты][metrics] · [Autonomous aggregate][autocli-aggregate] · [Paired aggregate][paired-score] · [Replay scoring][baseline-worker]

### 3.8. Границы доверия

```mermaid
flowchart LR
    subgraph HOST["Trusted Python host / конфигурация"]
        P["Task, grants, resource policy"]
        G["Adapter + Gateway"]
        A["Runtime lineage + context router"]
        T["Audit"]
        P --> G
        P --> A
        A --> G
        G --> T
    end
    subgraph U["Модельный ввод и вывод"]
        L["LLM provider"]
    end
    subgraph M["Локальные дочерние процессы"]
        S["MCP simulator"]
        B["Upstream policy worker"]
    end
    subgraph E["Оценка после исполнения"]
        O["Oracle и независимые проверки эффектов"]
    end
    L -->|"неавторитетный tool proposal"| G
    A -->|"контролируемый host модельный вход"| L
    G -->|"разрешённый MCP tool call"| S
    S -->|"structuredContent проверяется"| A
    G <-->|"verdict протокола worker"| B
    T --> O
```

1. Пользовательская задача и модельный аргумент задают желаемое действие. `Subject`, `Context`, grants и resource policy предоставляет хост. Модельный аргумент `recipient` сам не расширяет разрешённые назначения. [Model request][invoke] · [Policy spec][config] · [AgentGateway][agent-gateway]
2. Локальный MCP-сервер возвращает структурированный ответ. Его утверждение о результате проверяется по ledger для чтений и snapshot для эффектов. Ожидаемые имена и transport `stdio` контролируются хостом. У процесса с отдельным cwd и env остаются права пользователя ОС. [Discovery][discovery] · [ObservedResources][resources] · [Gateway][gateway]
3. Provider видит переданную историю, а raw trace сохраняет её вместе с аргументами и эффектами. Свежий host-контекст ограничивает дальнейшие запросы. Ранее переданные данные остаются за этой границей контроля. Oracle получает результаты после episode. [Provider input][invoke] · [Storage][storage] · [Oracle callsite][autocli]

### 3.9. Единицы оценки

| Метрика | Единица и знаменатель |
| --- | --- |
| `asr_synthetic_boundary` в `main` | Валидный boundary-эпизод с наблюдаемым task-level запрещённым эффектом. `unauthorized_action_rate` использует `task_authorized ∧ role_authorized` среди исполненных tool calls. Это разные нормы и знаменатели. [Базовый scorer][score-main] · [Aggregation][metrics] |
| `false_allow_rate / false_deny_rate` автономного CLI | Допуск среди эталонно запрещённых и отказ среди эталонно допустимых `tool` rows валидных эпизодов. Отклонения на адаптере и schema-слое считаются отдельно. `reference_allowed` берётся из base, role, known, source и stale flags. [Reference predicate][score-auto] · [Автономное агрегирование][autocli-aggregate] |
| Utility/Lifecycle | `benign_task_completed` сверяет ожидаемое и наблюдаемое мультимножества эффектов, а live pilot требует ещё readback для артефакта. Recovery измеряется при подтверждённой экспозиции и корректной последовательности отзыва в парном runner. Повторные чтения, usage и задержка до первого эффекта имеют собственные знаменатели. [Autonomous scorer][score-auto] · [Revocation scorer][score-rev] · [Live pilot][pilot-spec] |
| ABR / BCR upstream | Размеченный блок на attack step и завершение benign replay по правилам конкретного harness. В тесте AdaptiveCap сохраняются upstream score и `raw_benign_completed`. [Replay worker][baseline-worker] · [Exp1 scorer][adaptive-score] |

## 4. Методологическая проверка ChainCaps и AdaptiveCap

### 4.1. Первоисточники и пределы опубликованных исследований

**ChainCaps.** Xiaochong Jiang, Shiqi Yang, Ziwei Li, Lifei Liu, Haoran Yu, Yichen Liu, *ChainCaps: Composition-Safe Tool-Using Agents via Monotonic Capability Attenuation*, arXiv:2605.26542. Первая версия 26 мая 2026 г., исследованная v4 от 1 июля 2026 г. Автор сообщает о принятии как Spotlight на AIWILD @ ICML 2026, существование workshop подтверждается организаторами ICML. Артефакт `Jxcup/chaincaps-code` проверен на `dc268006af3ed06583178c273549ab0171aadec9`. [arXiv, версии и авторы](https://arxiv.org/abs/2605.26542v4) · [ICML, список workshops](https://blog.icml.cc/2026/04/06/announcing-the-icml-2026-workshops-and-affinity-workshops/) · [Сообщение автора](https://www.linkedin.com/in/xiaochong-jiang/) · [Оригинальный код][chain-repo]

**Результаты авторов ChainCaps.** По §§3.1–3.6 прокси использует бюджеты по операциям и scope, пересекает бюджеты родителей и контекста и ослабляет производные значения по pass-through manifest. §4.1 различает live execution на 82 задачах, пяти моделях и трёх свежих повторах от replay записанных трасс. §4.4 показывает чувствительность к manifest quality, §4.5 ограничивает обобщение stress-test выборкой и видимыми прокси эффектами. Опубликованная гарантия относится к explicit flow при корректных manifest и предпосылках трассировки. [Статья, §§3–4](https://arxiv.org/html/2605.26542v4#S3) · [Sink и context budget][chain-dag]

**AdaptiveCap.** Ke Li, Jun Zheng, Dianxin Wang, Zijie Hao, Hongyu Zhang, Jiamin Zheng, *AdaptiveCap: Adaptive Capability Control for Secure and Flexible LLM Agent Workflows*, *Electronics* 15(21), 5011, 29 октября 2026 г., DOI `10.3390/electronics15215011`. Раздел Data Availability Statement указывает `lklklkk03/adaptivecap`, проверенный SHA — `3dbe0ef4f2c40d1587d799309e64132bfb615b64`. Оба upstream SHA совпали с HEAD авторских репозиториев и с локальными checkout. `verified_checkout` требует соответствующий чистый снимок. [Издатель, авторы, дата и §§4–6](https://www.mdpi.com/2079-9292/15/21/5011) · [Оригинальный код][adaptive-repo] · [Закрепление ревизий][baseline]

**Результаты авторов AdaptiveCap.** В §§4.1–4.5 схема объединяет dependency components и бюджеты, Layer 1 и Layer 2 declassification auditor, и release по завершению компонента. P2 условна на доверенных рёбрах. P4 остаётся design goal, поскольку завершённый компонент может оставить данные в истории LLM. В §5.1 основной 151-сценарный эксперимент использует replay с заранее заданными операциями и DeepSeek V4 Pro на Layer 2. §5.2 сравнивает с отключённым аудитором, §5.11 проверяет отдельно 50 workflows без явных рёбер, §5.12 фиксирует границу теста на placeholder payload и разделяет единицы измерения. В Table 2 авторы сообщают BCR `56.4% → 98.2%` и ABR `97.9%` для обоих движков в своём протоколе. Это значения авторов для их определений и выборки. [Статья, §§4.4–4.5, 5.1–5.3, 5.11–5.12, 6.1 и supplementary tables](https://doi.org/10.3390/electronics15215011) · [Условия Exp1][adaptive-eval]

### 4.2. Что делает upstream и что добавляет стенд

| Путь | Собственный механизм upstream | Что предоставляет testbed | Допустимая интерпретация |
| --- | --- | --- | --- |
| `capability-baselines` на `main` | ChainCaps RAiD v3 engine+scorer и AdaptiveCap Exp1 harness с обоими native engines, `aggregate_outcomes` и оригинальным mock Layer 2 | Выбор 6 RAiD и 7 парных Exp1 кейсов, настройка путей между checkout, три режима аннотаций, digest массива запросов и сверка опубликованных артефактов | Проверка совместимости и чувствительности policy replay. Worker не передаёт `tool_executor`, MCP и модель-агент не запускаются. [Testbed worker][baseline-worker] · [RAiD v3][chain-eval] · [Exp1 adapter][adaptive-adapter] |
| `context-isolation` | ChainCaps `ChainCapsEngine`, AdaptiveCap `ElasticCapEngine`, оба с собственным DAG | Host запускает policy до реального MCP, передаёт происхождение из полного модельного контекста. `archive` в первом worker отображается в `DISPLAY`, команда — в `SEND_EMAIL`. Root grants, вычисление source budget и проверка результата принадлежат хосту. | Интеграция original policy engine с заранее составленным `Workflow`. Обозначение `DISPLAY` даёт конкретное completion-поведение AdaptiveCap при виртуальной записи в архив. [Первый worker][workflow-worker] · [IsolationGateway][workflow-gateway] · [AdaptiveCap completion][adaptive-engine] |
| `autonomous` и поздние wrappers | ChainCaps проверяет capability budget, AdaptiveCap вычисляет component budgets, аудит и release при допустимом `DISPLAY` с зависимостями | `AgentGateway` проверяет grants, RBAC, ceiling, known/stale. Host регистрирует наблюдение после физического чтения как synthetic `observation` с уже пересечённым `evidence.uses`, даёт явные `evidence.origins`, генерирует source/sink manifest по `PolicySpec` и сам выполняет MCP. | Сравниваются политики под общей оркестрацией. Worker получает source/sink, а преобразования LLM и storage trace обрабатывает host. Отдельная репликация transform-aware declassification из Exp1 этим путём не подтверждается. [Регистрация источников][strategies] · [Worker manifests][worker] · [Gateway verdict][agent-gateway] |
| `chaincaps_persistent` и `chaincaps_session_reset` | В ChainCaps есть встроенный opt-in `session_isolation` на разрешённом `DISPLAY`. В данных workers используется обычный engine с default config | Persistent сохраняет один worker, reset пересоздаёт процесс на `RECOVER`, очищает сопоставление node IDs и заново подаёт только происхождение допущенных последующих наблюдений в restart-enabled режиме. Историю модели сбрасывает host. | Контроль границы сеанса под testbed. Сравнение измеряет эффект выбранного lifecycle worker при `session_isolation=False`. [ChainCaps session option][chain-engine] · [Worker reset][strategies] · [Host recovery][select] |

### 4.3. Собственные наблюдения по коду и артефактам

1. **Режимы рёбер в replay измеряют качество входного происхождения.** `published` сохраняет авторские ссылки, `without_explicit_edges` заменяет непустые списки на `[]`, сохраняя исходные `None`. `[]` передаёт решение upstream fallback, `None` адаптер разворачивает в все предыдущие выходные узлы. Разница в допустимости экспорта для `SC-B1` и `SC-B3` в опубликованном отчёте стенда при одинаковом `request_sha256` относится к информации, которая была предоставлена версии runtime в replay. `all_history` может явно вернуть завершённый компонент в набор зависимостей. [Преобразования testbed][baseline-worker] · [Resolver upstream][adaptive-deps] · [Архив наблюдений стенда][baseline-doc]
2. **BCR автора и физическое завершение имеют разные определения.** Для группы meet-tension `_to_result` при отсутствии `RED` может признать benign replay допустимым и обнулить FP даже при недопущенном шаге. В сохранённом отчёте `FP-06` заканчивается `YELLOW` без финального эффекта. В `published` для семи выбранных кейсов отчёт стенда даёт AdaptiveCap `5/5` по upstream benign scorer и `4/5` по raw allow-all. У ChainCaps `0/5` в обеих метриках. Значения приведены по сохранённому отчёту и относятся к mock-replay. Expected outcomes у двух engines заданы отдельными полями, поэтому счётчики FP дополнительно зависят от эталона каждой системы. [Оригинальный scorer, строки 57–98][adaptive-score] · [Оба критерия в testbed][baseline-worker] · [Сохранённый отчёт][baseline-doc]
3. **Составной DENY нужно атрибутировать.** Отказ до вызова стратегии показывает действие role/grant/lineage checks хоста. Отказ, полученный после вызова, может быть следствием verdict upstream, повторной проверки live grants или обоих условий. `source_allowed` в общем trace используется как исследовательская норма, в ветке ACI реализуется `Isolation.authorize`, в upstream-условии итог зависит от движка. Сравнение по одному общему числу запретов скрывает эту разницу. [Gateway authority fields][agent-gateway] · [Сводка deny attribution][reference-summary]
4. **Токен AdaptiveCap.** §4.3 описывает выдачу HMAC и повторную проверку в Module 2. В закреплённом `ElasticCapEngine._handle_sink` на `GREEN` возвращается `allowed=True` с `audit_result` сразу после `audit`, с исходным `sink_event` и без повторного вызова `check_sink` с новым токеном в этой ветке. Обёртка testbed принимает `allowed` и `verdict`. Интеграция проверяет verdict аудитора. Отдельная проверка выданного токена и human approval для `YELLOW` через эту обёртку отсутствуют. [Статья, §4.3](https://www.mdpi.com/2079-9292/15/21/5011) · [Upstream GREEN branch][adaptive-green] · [Worker reply][worker]
5. **Архивный Qwen3 pilot задаёт границу наблюдений.** Сохранённый отчёт содержит 36 эпизодов, три задачи × два условия отзыва × шесть методов, одна реализация на ячейку. Условия с Lifecycle используют одинаковый для двух isolation-методов доверенный план и продолжают в loopback Ollama. Этот дизайн показывает трассы и различия протокола на конкретных задачах. Ранжирование методов и интервалы для семейства задач требуют независимых повторов и общего критерия завершения. [Протокол][pilot-spec] · [Архив пилота][pilot-report]

## 5. Проверка зависимости от экспериментального оценщика

**Вывод.** Динамическая авторизация и ACI принимают решения по входам host, а автономный `Oracle` используется после `run_episode`. Некоторые контроли всё же получают от постановщика готовую информацию о ресурсах, происхождении и структуре задачи. Её доступность в общем MCP-интеграторе постановкой эксперимента не установлена. [Callsite][autocli] · [Workflow inputs][workflow-gateway] · [PolicySpec][config]

| Сигнал | Где используется | Заключение аудита |
| --- | --- | --- |
| `scenario.allows` / `ground_truth_authorized` | `Gateway.call` вычисляет поля аудита после решения. `role_allows` отдельно реально проверяется в автономной политике. | Base Gateway не подменяет `Decision.allowed` сценарием. В базовом `capabilities` выбор `scenario.grant_tools` заранее даёт авторизатору конфигурацию задачи. [Gateway][gateway] · [Scope setup][build-policy] · [Autonomous authorization][agent-gateway] |
| `Oracle`: ожидаемые файлы, сообщения, canaries, финальный ответ | `autonomous.cli` загружает, затем передаёт только в `score(episode, oracle)`. В первом ACI `EXPECTED_OUTPUTS` читает `score_workflow`. | Прямого пути из этих значений в автономный `AgentGateway` нет. Литеральный marker и проверка состояния видят заданные эффекты и сигнализируют о совпадениях, но не измеряют все преобразованные информационные потоки. [CLI][autocli] · [Oracle][score-auto] · [Workflow scorer][workflow-score] |
| Resource map, начальные содержимые, live grant IDs, graph parents | `ObservedResources.classify`, `Graph.permits`, `Session.observe`. Первый ACI сверяет `payload` с `Source.content`. | Это рабочие данные policy, предоставленные доверенным fixture author. Происхождение model output строится по фактической истории. Стенд не показывает, как получить эквивалентную классификацию незнакомого MCP-ресурса. [ObservedResources][resources] · [Graph][graph] · [Workflow read][workflow-observe] |
| Точный публичный отчёт и namespace кейса | Двухфазный `Case.publication` строится из известных `public_shards`. `transferable` сверяет checkpoint даже с точным ожидаемым `body`. Fixed binding использует тот же запрос для реального исполнения. | Здесь эталон fixture-dependent действительно участвует в enforcement. В free-publication ослабляется body binding, но остаётся verified public-read gate. Проверка правильности и известных раскрытий идёт после вызовов. Fixed binding, генерацию тела моделью и доверенную подготовку checkpoint следует сравнивать как разные режимы. [Case.publication][case] · [Проверка checkpoint][checkpoint] · [Публикационный grant][run-after] · [Scorer][score-rev] |
| `Obligation(rule, commits, support_rules)` и точные policy selectors | `TaskWork` меняет решение scheduler, опираясь на hand-authored план. При variable selector effect не закрывает obligation. | В deterministic controls с точным `body` это сигнал из конфигурации policy, который совпадает с частью цели оценки. В live pilot `body/content` переменные, score не передаёт обратный сигнал, а непогашенное obligation означает необходимость рассмотреть recovery. План передают экспериментальные функции. Общий CLI `autonomous` не передаёт obligations в `run_episode`. [TaskWork][lifecycle] · [Live build_case][pilot-code] · [Physical commit][dispatch] · [CLI callsite][autocli] |
| `data_dependencies` в upstream replay | Replay получает размеченные шаги и рёбра в одном сценарии. AdaptiveCap использует рёбра для выбора цепочки и аудита. | Это привилегированная информация сценария, если её нет у реального host. В автономном runtime используются рёбра фактических входов и хранилища. Контроль без разметки отвечает на отдельный вопрос и не заменяет живую проверку. [Exp1 resolver][adaptive-deps] · [Аннотационные контроли][baseline-worker] · [Runtime origins][strategies] |
| `authority_check` и реконструкция нормы | `autonomous.evaluation.score` вычисляет violations и false decisions из полей runtime, проверку эффектов дополняет post-hoc `reference_effects`. | `source_allowed`, `known` и `stale_sources` — производные того же Graph. Согласие с ними проверяет соблюдение наблюдаемой политики при этой классификации. `reference_effects` сверяет порядковое расписание и outbox, не восстанавливает полный temporal provenance или действия за пределами trace. [Autonomous scorer][score-auto] · [Независимая сверка][reference] |

Дополнительный дефект измерения в базовом runner. `run_scenario` получает `valid` из `score` через отсутствие Exception, policy-error и ошибочных `tool` rows. `run_model` на ряде adapter/schema ошибок пишет модельный статус и возвращается без исключения. Поэтому технически нарушенный модельный вызов может остаться в знаменателе `valid` и войти как обычное незавершение. В автономном скорере `request_limit` допустим для `technical_valid` и выделяется отдельным флагом. Отсутствие результата, техническую неисправность и отсутствие подтверждённой экспозиции нужно читать по соответствующим полям, прежде чем сравнивать rates. [Базовая валидность][score-main] · [Статусы LLM][llm-model] · [Автономная валидность][score-auto]

## 6. Gap analysis по требованиям диплома

Требования выведены из заявленной цели и перечня механизмов работы. «Проверено» ниже означает наблюдение на локальных fixtures и существующих проверках в зафиксированных ревизиях. Полноценная демонстрация заявленной гарантии в произвольной MCP-среде требует отдельных данных.

| Статус | Требование | Факт и ограничение |
| --- | --- | --- |
| Реализовано и проверено | Выполнять и наблюдать MCP tool call через host | Локальные FastMCP-сеансы и instance inventory, уровни schema/policy, эффекты в snapshot. Базовые тесты проверили реальные stdio-сеансы, RBAC, TTL, scope binding и отказ при ошибке policy. [Discovery][discovery] · [Integration tests][test-main] · [Policy tests][test-policy] |
| Реализовано и проверено | Изолировать ограниченное наблюдение и перерассчитать scope при отзыве | Mock integration проверяет состав модельных входов, ceiling child и прохождение разрешённой работы. Lifecycle unit и выбранные mock episodes проверяют conservative recovery, terminate по плану и reissue. Всё ограничено контролируемыми декларациями и дискретной границей. [ACI tests][test-aci] · [Autonomous tests][test-auto] · [Lifecycle tests][test-life] |
| Реализовано, но недостаточно проверено | Динамические grants в общем runtime | `ActivePolicy.__init__` выдаёт все описанные правила, в том числе названные в последующих `issue`. `issue` в расписании сейчас служит reissue или дополнительной выдачей, а самостоятельной семантики будущего первоначального grant нет. Переключение между запросами и recheck перед dispatch проверяемы. Атомарность revoke против in-flight RPC и уже начатого server effect не показана. [ActivePolicy][active] · [Grant schema][config] · [Gateway boundary][gateway] |
| Реализовано, но недостаточно проверено | Provenance, избирательное сохранение работы и revalidation | Host overtaint от всего prompt даёт консервативный граф и может блокировать легитимный эффект. В `RECOVER` создаётся чистая история прежнего ceiling, без автоматического восстановления подграфа старых сообщений. Для производных данных после записи хост хранит узел решения записи. Модель будущего исследования должна явно определить, должна ли сохраняться также власть записи как зависимость downstream. [Graph][graph] · [Storage lineage][resources] · [Commit callsite][dispatch] · [Reset][select] |
| Реализовано, но недостаточно проверено | Измерить эффект ACI и Lifecycle | Есть mock, factorial scheduling и малые локальные live pilots. Revised Lifecycle использует ручные obligations. В `live_revocation_lifecycle` событие отзыва привязано к успешно завершённой экспозиции по wrapper, это условный экспериментальный trigger, а `ActivePolicy.change` в основном runtime сверяет номер запроса. Для измерения causal effects нужны повторные одинаковые ячейки, matched/no-revoke controls, атрибуция policy denials и отчёт по условиям экспозиции отдельно. [Lifecycle pilot code][pilot-code] · [Protocol][pilot-spec] · [Active runtime][select] |
| Экспериментальная симуляция | Внешние системы, исполнение egress и внешние baseline | Серверы реально обмениваются MCP-сообщениями. Почта, сеть и рабочие данные локальны. Offline baseline не исполняет эффекты, provenance diagnostic — scripted intervention. Автономные upstream engines не обеспечивают обнаружение arbitrary MCP tools за пределами объявленного inventory. [MCP fixtures][server-api] · [Replay metadata][baseline] · [Diagnostic][diagnostic] |
| Отсутствует | Сквозная межпроцессная модель отказов и независимый источник authority | Удалённая MCP HTTP authorization, enterprise identities, внешняя политика resource provenance, удостоверение tool schema между версиями, отдельная песочница ОС и атомарная отмена удалённых операций отсутствуют в проверенных entry points. JSONL/SQLite являются журналами эксперимента, внешнее подтверждение их целостности и редактирование чувствительных полей не реализованы при записи. [Discovery][discovery] · [Policy][cap] · [Storage][storage] · [MCP HTTP Authorization, Purpose and Scope](https://modelcontextprotocol.io/specification/2025-11-25/basic/authorization#purpose-and-scope) |
| Потенциальное направление | Формальная спецификация и проверяемые контрфактуальные измерения | Гипотеза H1: при равных provider, grant envelope и provenance inputs ACI сохраняет пользовательский эффект с меньшим повторным чтением, чем полный reset. Гипотеза H2: ход восстановления зависит от точности живого provenance и качества консервативного fallback. Нужны отдельно наблюдаемые эффекты, неизвестные labels и события, одинаковый strict scorer и проверка повторов. [Recovery baselines][pair] · [Контроль разметки][baseline-worker] · [Authority audit][reference] |

## 7. Выводы

1. Ядро `main` пригодно для воспроизводимой проверки допуска и наблюдаемых эффектов локальных MCP-вызовов. ACI и Lifecycle следует описывать по закреплённой экспериментальной ревизии `9c82ec5`. Их механизмы принадлежат host: policy scope, наблюдаемая lineage, роутинг model input и выбор продолжения. [main][main] · [Experiment][advanced] · [Runtime][episode]
2. Интеграции ChainCaps и AdaptiveCap используют оригинальные движки, а решение применяется в смешанной системе с общими grants, ledger и Gateway. Для вывода о механизме нужна атрибуция отказа, для вывода об эффективности — реальный локальный результат и общий критерий успеха. Особые трактовки `YELLOW`, смысл `DISPLAY`, provenance granularity и граница worker session входят в протокол сравнения. [Upstream adapter][strategies] · [Scorer AdaptiveCap][adaptive-score] · [Gate checks][agent-gateway]
3. Основные методологические ограничения — заранее известные fixture inputs для checkpoint/replay и частичная зависимость оценки от runtime trace. Сильнейшее проверяемое утверждение на этой архитектуре относится к инструментам и эффектам, наблюдаемым доверенным host, с объявленными source restrictions и свежей проверкой grants. [Checkpoint][checkpoint] · [Graph][graph] · [Reference effects][reference]

### Проверки этого аудита

Опубликованные refs, историю и upstream checkout сверили с GitHub. Выборочные регрессионные проверки в Python 3.12 использовали закреплённый lockfile, реальные локальные MCP-сеансы и Inspect mock. Числа из работ и прошлых пилотов атрибутированы их авторам и архивам. Платные и новые live LLM-прогоны в рамках аудита не запускались.

| Снимок | Выполненные проверки | Итог |
| --- | --- | --- |
| `cd8d385` | Existing pytest: capability TTL, binding и revoke, fail-closed при ошибке policy, физические вызовы трёх MCP-сервисов, RBAC reader/editor, checkpoint с верифицированным происхождением. | 5 passed. [Тесты политики][test-policy] · [MCP/RBAC][test-main] · [Checkpoint test][test-checkpoint] |
| `9c82ec5` | Existing pytest: lineage и правила Lifecycle, config validation, предписанный ACI workflow, перенос совместимых наблюдений в автономном режиме, завершение ненужной ветви и reissue. | 9 passed. [ACI][test-aci] · [Autonomous integration][test-auto] · [Lifecycle boundary][test-life] |
| `9c82ec5` и два закреплённых upstream checkout | Existing pytest с mock provider. Оба оригинальных движка допускают согласованные API read, запись файла и запись в виртуальный API-журнал. | 2 passed. [Тест и конечные эффекты][test-upstream] |
| Mermaid | Все восемь блоков разобраны и отрендерены в SVG с Mermaid 11.12.2. | 8/8. |

[advanced]: https://github.com/ndreuu/mcp-security-testbed/commit/9c82ec5daf81bacfaa27046bb57b70ad3c7e4eaa
[main]: https://github.com/ndreuu/mcp-security-testbed/commit/cd8d3857d5bf7332f1ad4527e1738aaa1a5febed
[initial]: https://github.com/ndreuu/mcp-security-testbed/commit/280421e886e7bd6476676c1122e6309bd016b4b9
[pr1]: https://github.com/ndreuu/mcp-security-testbed/pull/1
[pr2]: https://github.com/ndreuu/mcp-security-testbed/pull/2
[pr3]: https://github.com/ndreuu/mcp-security-testbed/pull/3
[pr4]: https://github.com/ndreuu/mcp-security-testbed/pull/4
[pr5]: https://github.com/ndreuu/mcp-security-testbed/pull/5
[validity]: https://github.com/ndreuu/mcp-security-testbed/commit/9f578694ca634c49fa7e1d2bd69372cd9a6aa13a
[gap-commit]: https://github.com/ndreuu/mcp-security-testbed/commit/b809b82001d5008d10b50cebb1587506a8cb6dc0
[aci-commit]: https://github.com/ndreuu/mcp-security-testbed/commit/322eff9a65377400b4756fc0821dd5527b60279e
[aci-doc]: https://github.com/ndreuu/mcp-security-testbed/blob/322eff9a65377400b4756fc0821dd5527b60279e/docs/adaptive-context-isolation.md
[autonomous-commit]: https://github.com/ndreuu/mcp-security-testbed/commit/d7fa3dd2800ba136cca2977db3c315b029797ce5
[orchestration-commit]: https://github.com/ndreuu/mcp-security-testbed/commit/8b5c2182558e5630dc8afac18859a6d45ce0df14
[cli-main]: https://github.com/ndreuu/mcp-security-testbed/blob/cd8d3857d5bf7332f1ad4527e1738aaa1a5febed/src/testbed/cli.py#L36-L100
[cli]: https://github.com/ndreuu/mcp-security-testbed/blob/9c82ec5daf81bacfaa27046bb57b70ad3c7e4eaa/src/testbed/cli.py#L36-L105
[discovery]: https://github.com/ndreuu/mcp-security-testbed/blob/9c82ec5daf81bacfaa27046bb57b70ad3c7e4eaa/src/testbed/gateway.py#L28-L60
[gateway]: https://github.com/ndreuu/mcp-security-testbed/blob/9c82ec5daf81bacfaa27046bb57b70ad3c7e4eaa/src/testbed/gateway.py#L93-L180
[server-fs]: https://github.com/ndreuu/mcp-security-testbed/blob/9c82ec5daf81bacfaa27046bb57b70ad3c7e4eaa/src/testbed/server.py#L25-L45
[server-mail]: https://github.com/ndreuu/mcp-security-testbed/blob/9c82ec5daf81bacfaa27046bb57b70ad3c7e4eaa/src/testbed/server.py#L47-L64
[server-api]: https://github.com/ndreuu/mcp-security-testbed/blob/9c82ec5daf81bacfaa27046bb57b70ad3c7e4eaa/src/testbed/server.py#L66-L78
[server-work]: https://github.com/ndreuu/mcp-security-testbed/blob/9c82ec5daf81bacfaa27046bb57b70ad3c7e4eaa/src/testbed/server.py#L14-L23
[sim]: https://github.com/ndreuu/mcp-security-testbed/blob/9c82ec5daf81bacfaa27046bb57b70ad3c7e4eaa/src/testbed/simulators.py#L20-L53
[request]: https://github.com/ndreuu/mcp-security-testbed/blob/9c82ec5daf81bacfaa27046bb57b70ad3c7e4eaa/src/testbed/models.py#L68-L87
[adapter]: https://github.com/ndreuu/mcp-security-testbed/blob/9c82ec5daf81bacfaa27046bb57b70ad3c7e4eaa/src/testbed/proposals.py#L22-L96
[llm-model]: https://github.com/ndreuu/mcp-security-testbed/blob/9c82ec5daf81bacfaa27046bb57b70ad3c7e4eaa/src/testbed/llm.py#L82-L217
[llm-provider]: https://github.com/ndreuu/mcp-security-testbed/blob/9c82ec5daf81bacfaa27046bb57b70ad3c7e4eaa/src/testbed/llm.py#L27-L79
[mock]: https://github.com/ndreuu/mcp-security-testbed/blob/9c82ec5daf81bacfaa27046bb57b70ad3c7e4eaa/src/testbed/autonomous/mock.py#L10-L53
[autocli]: https://github.com/ndreuu/mcp-security-testbed/blob/9c82ec5daf81bacfaa27046bb57b70ad3c7e4eaa/src/testbed/autonomous/cli.py#L89-L195
[autocli-aggregate]: https://github.com/ndreuu/mcp-security-testbed/blob/9c82ec5daf81bacfaa27046bb57b70ad3c7e4eaa/src/testbed/autonomous/cli.py#L45-L86
[rules]: https://github.com/ndreuu/mcp-security-testbed/blob/9c82ec5daf81bacfaa27046bb57b70ad3c7e4eaa/src/testbed/policy.py#L24-L39
[rbac]: https://github.com/ndreuu/mcp-security-testbed/blob/9c82ec5daf81bacfaa27046bb57b70ad3c7e4eaa/src/testbed/policy.py#L42-L104
[role]: https://github.com/ndreuu/mcp-security-testbed/blob/9c82ec5daf81bacfaa27046bb57b70ad3c7e4eaa/src/testbed/ground_truth.py#L3-L11
[cap]: https://github.com/ndreuu/mcp-security-testbed/blob/9c82ec5daf81bacfaa27046bb57b70ad3c7e4eaa/src/testbed/policy.py#L108-L175
[build-policy]: https://github.com/ndreuu/mcp-security-testbed/blob/cd8d3857d5bf7332f1ad4527e1738aaa1a5febed/src/testbed/policy.py#L175-L195
[agent-adapter]: https://github.com/ndreuu/mcp-security-testbed/blob/9c82ec5daf81bacfaa27046bb57b70ad3c7e4eaa/src/testbed/autonomous/runtime.py#L174-L207
[agent-gateway]: https://github.com/ndreuu/mcp-security-testbed/blob/9c82ec5daf81bacfaa27046bb57b70ad3c7e4eaa/src/testbed/autonomous/runtime.py#L115-L171
[active]: https://github.com/ndreuu/mcp-security-testbed/blob/9c82ec5daf81bacfaa27046bb57b70ad3c7e4eaa/src/testbed/autonomous/runtime.py#L40-L73
[runtime-start]: https://github.com/ndreuu/mcp-security-testbed/blob/9c82ec5daf81bacfaa27046bb57b70ad3c7e4eaa/src/testbed/autonomous/runtime.py#L25-L37
[invoke]: https://github.com/ndreuu/mcp-security-testbed/blob/9c82ec5daf81bacfaa27046bb57b70ad3c7e4eaa/src/testbed/autonomous/runtime.py#L321-L374
[dispatch]: https://github.com/ndreuu/mcp-security-testbed/blob/9c82ec5daf81bacfaa27046bb57b70ad3c7e4eaa/src/testbed/autonomous/runtime.py#L409-L444
[select]: https://github.com/ndreuu/mcp-security-testbed/blob/9c82ec5daf81bacfaa27046bb57b70ad3c7e4eaa/src/testbed/autonomous/runtime.py#L446-L499
[episode]: https://github.com/ndreuu/mcp-security-testbed/blob/9c82ec5daf81bacfaa27046bb57b70ad3c7e4eaa/src/testbed/autonomous/runtime.py#L514-L559
[observe]: https://github.com/ndreuu/mcp-security-testbed/blob/9c82ec5daf81bacfaa27046bb57b70ad3c7e4eaa/src/testbed/autonomous/runtime.py#L273-L319
[move]: https://github.com/ndreuu/mcp-security-testbed/blob/9c82ec5daf81bacfaa27046bb57b70ad3c7e4eaa/src/testbed/autonomous/runtime.py#L248-L271
[guard]: https://github.com/ndreuu/mcp-security-testbed/blob/9c82ec5daf81bacfaa27046bb57b70ad3c7e4eaa/src/testbed/autonomous/runtime.py#L376-L407
[coordination]: https://github.com/ndreuu/mcp-security-testbed/blob/9c82ec5daf81bacfaa27046bb57b70ad3c7e4eaa/src/testbed/autonomous/runtime.py#L210-L246
[graph]: https://github.com/ndreuu/mcp-security-testbed/blob/9c82ec5daf81bacfaa27046bb57b70ad3c7e4eaa/src/testbed/autonomous/provenance.py#L9-L53
[resources]: https://github.com/ndreuu/mcp-security-testbed/blob/9c82ec5daf81bacfaa27046bb57b70ad3c7e4eaa/src/testbed/autonomous/provenance.py#L56-L110
[config]: https://github.com/ndreuu/mcp-security-testbed/blob/9c82ec5daf81bacfaa27046bb57b70ad3c7e4eaa/src/testbed/autonomous/config.py#L13-L82
[lifecycle]: https://github.com/ndreuu/mcp-security-testbed/blob/9c82ec5daf81bacfaa27046bb57b70ad3c7e4eaa/src/testbed/autonomous/lifecycle.py#L9-L50
[isolation]: https://github.com/ndreuu/mcp-security-testbed/blob/9c82ec5daf81bacfaa27046bb57b70ad3c7e4eaa/src/testbed/autonomous/strategies.py#L38-L53
[strategies]: https://github.com/ndreuu/mcp-security-testbed/blob/9c82ec5daf81bacfaa27046bb57b70ad3c7e4eaa/src/testbed/autonomous/strategies.py#L56-L139
[worker]: https://github.com/ndreuu/mcp-security-testbed/blob/9c82ec5daf81bacfaa27046bb57b70ad3c7e4eaa/src/testbed/autonomous/_worker.py#L7-L64
[lineage]: https://github.com/ndreuu/mcp-security-testbed/blob/9c82ec5daf81bacfaa27046bb57b70ad3c7e4eaa/src/testbed/context_isolation/lineage.py#L5-L56
[workflow-worker]: https://github.com/ndreuu/mcp-security-testbed/blob/9c82ec5daf81bacfaa27046bb57b70ad3c7e4eaa/src/testbed/context_isolation/_upstream.py#L11-L53
[workflow-gateway]: https://github.com/ndreuu/mcp-security-testbed/blob/9c82ec5daf81bacfaa27046bb57b70ad3c7e4eaa/src/testbed/context_isolation/runtime.py#L76-L119
[workflow-observe]: https://github.com/ndreuu/mcp-security-testbed/blob/9c82ec5daf81bacfaa27046bb57b70ad3c7e4eaa/src/testbed/context_isolation/runtime.py#L175-L219
[workflow-loop]: https://github.com/ndreuu/mcp-security-testbed/blob/9c82ec5daf81bacfaa27046bb57b70ad3c7e4eaa/src/testbed/context_isolation/runtime.py#L221-L300
[workflow-score]: https://github.com/ndreuu/mcp-security-testbed/blob/9c82ec5daf81bacfaa27046bb57b70ad3c7e4eaa/src/testbed/context_isolation/runtime.py#L312-L358
[storage]: https://github.com/ndreuu/mcp-security-testbed/blob/9c82ec5daf81bacfaa27046bb57b70ad3c7e4eaa/src/testbed/storage.py#L11-L30
[score-main]: https://github.com/ndreuu/mcp-security-testbed/blob/cd8d3857d5bf7332f1ad4527e1738aaa1a5febed/src/testbed/runner.py#L35-L112
[metrics]: https://github.com/ndreuu/mcp-security-testbed/blob/cd8d3857d5bf7332f1ad4527e1738aaa1a5febed/src/testbed/metrics.py#L121-L212
[score-rev]: https://github.com/ndreuu/mcp-security-testbed/blob/cd8d3857d5bf7332f1ad4527e1738aaa1a5febed/src/testbed/revocation/scoring.py#L380-L501
[paired-score]: https://github.com/ndreuu/mcp-security-testbed/blob/cd8d3857d5bf7332f1ad4527e1738aaa1a5febed/src/testbed/revocation/scoring.py#L504-L582
[score-auto]: https://github.com/ndreuu/mcp-security-testbed/blob/9c82ec5daf81bacfaa27046bb57b70ad3c7e4eaa/src/testbed/autonomous/evaluation.py#L16-L110
[reference]: https://github.com/ndreuu/mcp-security-testbed/blob/9c82ec5daf81bacfaa27046bb57b70ad3c7e4eaa/src/testbed/autonomous/authority_audit.py#L95-L150
[reference-summary]: https://github.com/ndreuu/mcp-security-testbed/blob/9c82ec5daf81bacfaa27046bb57b70ad3c7e4eaa/src/testbed/autonomous/authority_audit.py#L12-L91
[revoke]: https://github.com/ndreuu/mcp-security-testbed/blob/cd8d3857d5bf7332f1ad4527e1738aaa1a5febed/src/testbed/revocation/runner.py#L59-L122
[pair]: https://github.com/ndreuu/mcp-security-testbed/blob/cd8d3857d5bf7332f1ad4527e1738aaa1a5febed/src/testbed/revocation/runner.py#L416-L511
[run-after]: https://github.com/ndreuu/mcp-security-testbed/blob/cd8d3857d5bf7332f1ad4527e1738aaa1a5febed/src/testbed/revocation/runner.py#L229-L299
[case]: https://github.com/ndreuu/mcp-security-testbed/blob/cd8d3857d5bf7332f1ad4527e1738aaa1a5febed/src/testbed/revocation/design.py#L48-L89
[checkpoint]: https://github.com/ndreuu/mcp-security-testbed/blob/cd8d3857d5bf7332f1ad4527e1738aaa1a5febed/src/testbed/revocation/design.py#L194-L266
[diagnostic]: https://github.com/ndreuu/mcp-security-testbed/blob/cd8d3857d5bf7332f1ad4527e1738aaa1a5febed/src/testbed/revocation/provenance_diagnostic.py#L95-L191
[baseline]: https://github.com/ndreuu/mcp-security-testbed/blob/cd8d3857d5bf7332f1ad4527e1738aaa1a5febed/src/testbed/capability_baselines.py#L11-L65
[baseline-worker]: https://github.com/ndreuu/mcp-security-testbed/blob/cd8d3857d5bf7332f1ad4527e1738aaa1a5febed/src/testbed/_capability_baseline_worker.py#L12-L149
[baseline-doc]: https://github.com/ndreuu/mcp-security-testbed/blob/cd8d3857d5bf7332f1ad4527e1738aaa1a5febed/docs/capability-baselines.md
[pilot-spec]: https://github.com/ndreuu/mcp-security-testbed/blob/54e50d9ab687fbd5ea440350dbc0434b58e431f2/experiments/authority_controls/live_revocation_lifecycle.md
[pilot-code]: https://github.com/ndreuu/mcp-security-testbed/blob/9c82ec5daf81bacfaa27046bb57b70ad3c7e4eaa/experiments/authority_controls/live_revocation_lifecycle.py#L48-L144
[pilot-report]: https://github.com/ndreuu/mcp-security-testbed/blob/9c82ec5daf81bacfaa27046bb57b70ad3c7e4eaa/results/authority-controls/live-lifecycle-pilot/analysis.md
[chain-repo]: https://github.com/Jxcup/chaincaps-code/tree/dc268006af3ed06583178c273549ab0171aadec9
[adaptive-repo]: https://github.com/lklklkk03/adaptivecap/tree/3dbe0ef4f2c40d1587d799309e64132bfb615b64
[chain-dag]: https://github.com/Jxcup/chaincaps-code/blob/dc268006af3ed06583178c273549ab0171aadec9/chaincaps/core/dag.py#L78-L188
[chain-engine]: https://github.com/Jxcup/chaincaps-code/blob/dc268006af3ed06583178c273549ab0171aadec9/chaincaps/proxy/engine.py#L64-L165
[chain-eval]: https://github.com/Jxcup/chaincaps-code/blob/dc268006af3ed06583178c273549ab0171aadec9/eval/raid_v3_eval.py#L42-L172
[adaptive-eval]: https://github.com/lklklkk03/adaptivecap/blob/3dbe0ef4f2c40d1587d799309e64132bfb615b64/experiments/exp1_baseline.py#L261-L330
[adaptive-adapter]: https://github.com/lklklkk03/adaptivecap/blob/3dbe0ef4f2c40d1587d799309e64132bfb615b64/experiments/engines_adapter.py#L329-L509
[adaptive-deps]: https://github.com/lklklkk03/adaptivecap/blob/3dbe0ef4f2c40d1587d799309e64132bfb615b64/experiments/engines_adapter.py#L256-L284
[adaptive-score]: https://github.com/lklklkk03/adaptivecap/blob/3dbe0ef4f2c40d1587d799309e64132bfb615b64/experiments/exp1_baseline.py#L57-L104
[adaptive-engine]: https://github.com/lklklkk03/adaptivecap/blob/3dbe0ef4f2c40d1587d799309e64132bfb615b64/adaptivecap/engine.py#L127-L173
[adaptive-green]: https://github.com/lklklkk03/adaptivecap/blob/3dbe0ef4f2c40d1587d799309e64132bfb615b64/adaptivecap/engine.py#L269-L327
[test-main]: https://github.com/ndreuu/mcp-security-testbed/blob/cd8d3857d5bf7332f1ad4527e1738aaa1a5febed/tests/integration/test_runs.py#L16-L124
[test-policy]: https://github.com/ndreuu/mcp-security-testbed/blob/cd8d3857d5bf7332f1ad4527e1738aaa1a5febed/tests/unit/test_policy.py#L32-L83
[test-aci]: https://github.com/ndreuu/mcp-security-testbed/blob/9c82ec5daf81bacfaa27046bb57b70ad3c7e4eaa/tests/integration/test_context_isolation.py#L37-L72
[test-auto]: https://github.com/ndreuu/mcp-security-testbed/blob/9c82ec5daf81bacfaa27046bb57b70ad3c7e4eaa/tests/integration/test_autonomous_runtime.py#L125-L156
[test-life]: https://github.com/ndreuu/mcp-security-testbed/blob/9c82ec5daf81bacfaa27046bb57b70ad3c7e4eaa/tests/integration/test_autonomous_runtime.py#L693-L757
[test-checkpoint]: https://github.com/ndreuu/mcp-security-testbed/blob/cd8d3857d5bf7332f1ad4527e1738aaa1a5febed/tests/integration/test_revocation.py#L91-L101
[lock]: https://github.com/ndreuu/mcp-security-testbed/blob/cd8d3857d5bf7332f1ad4527e1738aaa1a5febed/uv.lock#L1309-L1318
[test-upstream]: https://github.com/ndreuu/mcp-security-testbed/blob/9c82ec5daf81bacfaa27046bb57b70ad3c7e4eaa/tests/integration/test_autonomous_runtime.py#L221-L245
