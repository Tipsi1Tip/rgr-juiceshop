# РГР — Аудит захищеності OWASP Juice Shop (варіант 7, профіль «ін'єкції»)

Наскрізний аудит захищеності навчального вебзастосунку **OWASP Juice Shop**
(Node.js / Express / Angular / SQLite + MarsDB) за профілем **ін'єкції**:
модель загроз → автоматизований аналіз (SAST/SCA/секрети) → ручне підтвердження
вразливостей → виправлення з регресійними тестами → повторний прогін «до/після».

Дисципліна «Безпека програмного забезпечення», НТУУ «КПІ ім. Ігоря Сікорського».

## Структура репозиторію

```
target/                     патчений вихідний код Juice Shop (пін c9f99228, тег vulnerable-baseline = еталон)
  routes/login.ts           V1  — виправлення SQLi входу (параметризація)
  routes/search.ts          V2/V3 — виправлення SQLi пошуку (параметризація)
  routes/trackOrder.ts      V4  — виправлення NoSQLi $where (польовий селектор)
  routes/updateProductReviews.ts  V5 — виправлення NoSQLi (валідація типу + multi:false)
  routes/showProductReviews.ts    V6 — виправлення NoSQLi/DoS (цілочисловий id)
  lib/rgrValidation.ts      новий валідатор (позитивна модель)
tools/semgrep/variant7.yml  власні правила SAST під профіль ін'єкцій
tools/{summarize,gate,compare}.py   зведення, критерій CI, порівняння до/після
scripts/run-all.sh          повний прогін на хості з Docker (деплой → докази → сканери → тести)
scripts/{run-scans,scan-before-after,exploit}.sh
tests/test_variant7.py      регресійні тести (pytest, падають на вразливій, проходять на виправленій)
compose.yml, deploy/nginx.conf   ізольований стенд (дві копії, внутрішня мережа, loopback)
.github/workflows/security.yml   конвеєр SAST/SCA/секрети + gate
hardening/security-notes.md      захист у глибину й залишкові рекомендації
scans/ evidence/ docs/run-logs/  артефакти прогону (докази, звіти сканерів, логи)
```

## Запуск (хост із Docker + Git)

```bash
# один коміт створює еталон; теги мають існувати до прогону
git tag vulnerable-baseline <baseline-commit>   # якщо ще не створено

# повний пайплайн: деплой, докази експлуатації, сканери до/після, тести
bash scripts/run-all.sh
```

Після прогону:

- `http://127.0.0.1:4281` — вразлива копія (офіційний образ OWASP),
- `http://127.0.0.1:4280` — виправлена копія (збірка з `target/`),
- докази запит/відповідь — у `evidence/4281` (exploited) і `evidence/4280` (blocked),
- звіти сканерів — у `scans/before` та `scans/after`,
- порівняння — `python3 tools/compare.py scans/before/summary.tsv scans/after/summary.tsv`.

## Підтверджені вразливості

| ID | Вразливість | Файл | CWE | CVSS |
|----|-------------|------|-----|------|
| V1 | SQLi — обхід автентифікації | `routes/login.ts` | CWE-89 | 9.8 |
| V2 | SQLi — UNION, викрадення облікових даних | `routes/search.ts` | CWE-89 | 7.5 |
| V3 | SQLi — розкриття схеми БД | `routes/search.ts` | CWE-89 | 5.3 |
| V4 | NoSQLi — перелік замовлень через `$where` | `routes/trackOrder.ts` | CWE-943 | 7.5 |
| V5 | NoSQLi — масове підроблення відгуків | `routes/updateProductReviews.ts` | CWE-943 | 6.5 |
| V6 | NoSQLi — `$where` (експлуатація/DoS НЕ підтверджена: у Docker-конфігурації id приводиться до числа) | `routes/showProductReviews.ts` | CWE-943 / CWE-400 | 6.5 |

Ціль використовується **виключно** у власному ізольованому середовищі. Застосування
засобів аудиту до сторонніх систем без письмового дозволу власника неприпустиме
(ст. 361–363-1 Кримінального кодексу України).
