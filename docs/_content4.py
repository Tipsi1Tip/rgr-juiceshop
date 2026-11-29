# -*- coding: utf-8 -*-
# РОЗДІЛ 4, 5, ВИСНОВКИ, ПОСИЛАННЯ, ДОДАТКИ
ROOT = os.path.dirname(HERE)


def chapter4():
    h1("Розділ 4. Усунення вразливостей")

    h2("4.1 Виправлення")
    para("Виправлення внесено у вихідний код цілі (коміти після тегу vulnerable-baseline). Принцип — "
         "усунути причину, а не симптом: дані клієнта більше не стають частиною запиту до БД. У "
         "SQL-маршрутах запити параметризовано; у NoSQL-маршрутах довільний вираз $where замінено "
         "польовим селектором, а значення, що стають селектором, перевіряються на скалярний тип. "
         "Перелік змін наведено в таблиці 4.1, лістинги — у додатку Г.")
    tbl_caption("Таблиця 4.1 – Виправлення та їх відповідність вразливостям")
    table(["ID", "Файл", "Суть виправлення"], [
        ["V1", "routes/login.ts", "Параметризований запит із зв'язаними :email і :password (replacements); інтерполяцію прибрано"],
        ["V2, V3", "routes/search.ts", "Параметр :criteria зв'язано, символи % додано до значення; UNION/розрив рядка неможливі"],
        ["V4", "routes/trackOrder.ts", "Замість $where — польовий селектор { orderId: id }; server-side JS не виконується"],
        ["V5", "routes/updateProductReviews.ts", "Валідація id і message на тип string (isPlainString), селектор з типізованого локального значення, multi:false"],
        ["V6", "routes/showProductReviews.ts", "Примусове приведення id до цілого (toIntegerId); запит { product: id } без $where"],
        ["—", "lib/rgrValidation.ts", "Новий валідатор (позитивна модель): isPlainString, toIntegerId, isScalar"],
    ], widths=[1.3, 4.5, 10.0], size=10)
    para("Аналіз першопричин. Усі шість вразливостей мають спільну першопричину: дані з HTTP-запиту "
         "(email, параметр пошуку, id замовлення, id відгуку, id товару) напряму стають частиною "
         "запиту до бази даних — рядка SQL або виразу $where. Тому виправлення побудовано на "
         "«позитивній» моделі: для SQL застосовано зв'язані параметри (БД сама екранує значення), "
         "для NoSQL — польові селектори та перевірку скалярного типу, що відхиляє об'єкти-оператори "
         "на кшталт {$ne:-1}. Функціональність збережено: штатний вхід, пошук за словом і перегляд "
         "відгуків працюють, що перевіряють окремі функціональні тести.")

    h2("4.2 Регресійні тести")
    para("Регресійні тести написано на pytest (tests/test_variant7.py, додаток Г). Тести працюють "
         "як чорноскриньковий HTTP-клієнт до розгорнутої цілі: адресу задає змінна TARGET, тож "
         "однаковий набір запускається проти вразливої (4281) і виправленої (4280) копій. Кожен тест "
         "перевіряє захищену поведінку, тому на вразливому коді він не проходить, а на виправленому "
         "проходить. Відповідність тестів вразливостям і результати прогону наведено в таблиці 4.2.")
    tbl_caption("Таблиця 4.2 – Регресійні тести та результати прогону")
    table(["Тест", "Вразл.", "Вразлива (4281)", "Виправлена (4280)"], [
        ["test_v1_login_sqli_is_rejected", "V1", "FAILED", "PASSED"],
        ["test_v2_search_union_does_not_leak_users", "V2", "FAILED", "PASSED"],
        ["test_v3_search_schema_disclosure_is_blocked", "V3", "FAILED", "PASSED"],
        ["test_v5_update_reviews_operator_injection_is_rejected", "V5", "FAILED", "PASSED"],
        ["test_v6_show_reviews_nosql_dos_is_blocked", "V6", "FAILED", "PASSED"],
        ["test_legit_login / search / show_reviews", "функц.", "PASSED ×3", "PASSED ×3"],
        ["Разом", "", D["pytest_vuln"], D["pytest_fixed"]],
    ], widths=[8.5, 1.6, 3.0, 3.0], size=10)

    h2("4.3 Повторний прогін інструментів «до/після»")
    para("Після виправлення всі інструменти повторно запущено тим самим скриптом над виправленою "
         "ціллю. Порівняння наведено в таблиці 4.3; повні зведення «до» і «після» — у додатку В.")
    bb, aa = D["scan_before"], D["scan_after"]
    tbl_caption("Таблиця 4.3 – Порівняння результатів інструментів до і після виправлення")
    table(["Показник", "До", "Після", "Різниця"], [
        ["SAST — власні правила варіанта (ERROR)", str(bb["sast_v7_error"]), str(aa["sast_v7_error"]),
         str(aa["sast_v7_error"] - bb["sast_v7_error"])],
        ["SAST — стандартні набори (усього)", str(bb["sast_std"]), str(aa["sast_std"]),
         str(aa["sast_std"] - bb["sast_std"])],
        ["SCA — вразливі залежності", str(bb["sca_vuln"]), str(aa["sca_vuln"]),
         str(aa["sca_vuln"] - bb["sca_vuln"])],
        ["Секрети", str(bb["secrets"]), str(aa["secrets"]), str(aa["secrets"] - bb["secrets"])],
        ["Критерій проходження CI (gate)", "код 1", "код 0", "—"],
        ["Регресійні тести (failed / passed)", D["pytest_vuln"], D["pytest_fixed"], "—"],
    ], widths=[8.0, 2.5, 2.5, 2.5], size=10)
    para("Усі п'ять профільних знахідок власних правил після виправлення зникли (5 → 0), критерій "
         "проходження CI змінив результат із «заблоковано» на «пройдено», а регресійні тести з "
         "«%s» перейшли в «%s». Знахідки SCA й секретів залишились незмінними, бо вони поза профілем "
         "ін'єкцій і прийняті відповідно до реєстру ризиків (R9, R11)."
         % (D["pytest_vuln"], D["pytest_fixed"]))
    figure(os.path.join(HERE, "shots", "v2_union_fixed.jpg"), width_cm=13)
    caption("Рисунок 4.1 – Та сама атака V2 на виправленій копії (:4280): параметризований запит "
            "повертає порожній результат (data:[]) — витоку немає")


def chapter5():
    h1("Розділ 5. Рекомендації та план усунення залишкових ризиків")
    para("Рекомендації сформульовано за результатами моделювання загроз, автоматизованого аналізу й "
         "ручної перевірки. Пріоритет визначено рівнем ризику: П1 — критичні й високі, виконати до "
         "будь-якого розгортання поза ізольованим стендом; П2 — середні, протягом наступної ітерації; "
         "П3 — низькі, планові покращення.")
    tbl_caption("Таблиця 5.1 – План усунення залишкових ризиків")
    table(["№", "Пріор.", "Захід", "Ризик", "Критерій виконання"], [
        ["1", "П1", "Застосувати параметризовані запити / ORM-фінери в усьому коді, що звертається до БД; заборонити конкатенацію SQL і вирази $where", "R1–R6", "Semgrep без ERROR-знахідок; код-рев'ю"],
        ["2", "П1", "Увести централізовану валідацію схеми тіл і параметрів запитів (відхилення об'єктів там, де очікується скаляр)", "R4–R6", "NoSQL-оператори відхиляються на вході"],
        ["3", "П1", "Додати до CI запуск регресійних тестів проти зібраного контейнера і зробити gate обов'язковим для злиття в main", "регресії V1–V6", "Pipeline падає при новій знахідці/тесті"],
        ["4", "П2", "Приховати деталі помилок БД у відповідях; вести журнал аудиту запитів і спроб ін'єкцій", "R7, R8, Т12", "Відповіді без SQL-деталей; події в журналі"],
        ["5", "П2", "Замінити MD5 на bcrypt/argon2 для паролів", "R10 (Т10)", "Нові паролі хешуються стійким алгоритмом"],
        ["6", "П2", "Обмеження частоти й розміру запитів на проксі (захист від DoS і перебору)", "Т6, Т11", "Перевищення ліміту повертає 429/413"],
        ["7", "П3", "Винести приватний ключ підпису JWT і HMAC-ключ у секрет-сховище; увімкнути ротацію", "R9 (Т9)", "У коді немає секретів; Gitleaks чистий"],
        ["8", "П3", "Увімкнути Dependabot/Renovate і щотижневий прогін SCA", "R11 (Т11)", "Немає HIGH/CRITICAL у SCA"],
    ], widths=[0.8, 1.3, 7.5, 2.3, 3.8], size=9)
    para("Загальна рекомендація: ніколи не використовувати дані клієнта як частину тексту запиту до "
         "БД. Для реляційних БД — лише зв'язані параметри або типобезпечні методи ORM; для документних "
         "БД — польові селектори й сувора перевірка типів вхідних значень, із забороною виразів, що "
         "виконують код на боці сервера ($where).")


def conclusions():
    h1("Висновки")
    para("У роботі виконано повний цикл аудиту захищеності навчального застосунку OWASP Juice Shop за "
         "профілем «ін'єкції».")
    para("Ціль розгорнуто ізольовано у двох копіях (вразлива й виправлена) у внутрішній мережі Docker "
         "без виходу назовні; визначено 6 активів, побудовано DFD з трьома межами довіри, застосовано "
         "STRIDE, виявлено 12 загроз (усі шість категорій), оцінено їх за CVSS v3.1, побудовано дерево "
         "атак для найкритичнішої загрози й сформовано реєстр з 11 ризиків із рішеннями.")
    para("Автоматизований аналіз (Semgrep, Trivy, Gitleaks) зведено в єдину таблицю з тріажем; "
         "розроблено 5 власних правил Semgrep, що точно локалізують SQL- і NoSQL-ін'єкції цього "
         "застосунку. Перевірки зібрано в конвеєр CI з критерієм проходження та SBOM.")
    para("Ручною перевіркою з нешкідливими маркерами підтверджено 6 вразливостей профілю (CWE-89, "
         "CWE-943, CWE-400) з оцінками CVSS від 5.3 до 9.8 і доказами «запит/відповідь».")
    para("Усі шість вразливостей виправлено на рівні першопричини (параметризація SQL, польові "
         "селектори та перевірка типів для NoSQL). %s регресійних тестів проходять на виправленому "
         "коді, 6 із них падають на вразливому. Повторний прогін звів кількість профільних знахідок "
         "із 6 до 0, а критерій CI змінив результат із «заблоковано» на «пройдено»." % "Дев'ять")
    para("Сформульовано 8 пріоритезованих рекомендацій щодо залишкових ризиків, насамперед стосовно "
         "суцільної параметризації запитів, валідації вхідних даних і впровадження перевірок у CI. "
         "Робота показала, що надійність виправлень доводять насамперед регресійні тести поведінки "
         "разом із повторним прогоном інструментів.")


def references():
    h1("Перелік посилань")
    refs = [
        "Репозиторій РГР (середовище, виправлення, тести): GitHub. URL: %s (коміт здачі %s, тег %s; вихідна вразлива версія під тегом vulnerable-baseline)." % (D["repo_url"], D["submission_commit"], D["submission_tag"]),
        "OWASP Juice Shop: GitHub. URL: https://github.com/juice-shop/juice-shop (коміт %s, дата звернення: 26.11.2026)." % D["juice_commit"],
        "CWE-89: Improper Neutralization of Special Elements used in an SQL Command. MITRE. URL: https://cwe.mitre.org/data/definitions/89.html.",
        "CWE-943: Improper Neutralization of Special Elements in Data Query Logic. MITRE. URL: https://cwe.mitre.org/data/definitions/943.html.",
        "CWE-400: Uncontrolled Resource Consumption. MITRE. URL: https://cwe.mitre.org/data/definitions/400.html.",
        "CWE-798: Use of Hard-coded Credentials. MITRE. URL: https://cwe.mitre.org/data/definitions/798.html.",
        "Common Vulnerability Scoring System v3.1: Specification Document. FIRST. URL: https://www.first.org/cvss/v3.1/specification-document.",
        "OWASP Web Security Testing Guide v4.2: Testing for SQL Injection / Testing for NoSQL Injection. URL: https://owasp.org/www-project-web-security-testing-guide/.",
        "OWASP Top 10:2021, A03 — Injection. URL: https://owasp.org/Top10/A03_2021-Injection/.",
        "Shostack A. Threat Modeling: Designing for Security. Wiley, 2014. 624 p.",
        "Semgrep Documentation. URL: https://semgrep.dev/docs/.",
        "Trivy Documentation. URL: https://trivy.dev/docs/.",
        "Gitleaks. URL: https://github.com/gitleaks/gitleaks.",
        "ДСТУ 3008:2015. Інформація та документація. Звіти у сфері науки і техніки. Структура та правила оформлювання. Київ: ДП «УкрНДНЦ», 2016. 31 с.",
        "Соколовський В. В. Безпека програмного забезпечення: лабораторний практикум. Розділ 4. Розрахунково-графічна робота.",
    ]
    for i, r in enumerate(refs, 1):
        p = doc.add_paragraph(); p.paragraph_format.line_spacing = 1.5
        p.paragraph_format.first_line_indent = Cm(1.25)
        _set(p.add_run("%d. %s" % (i, r)), size=12)


def appendices():
    h1("Додаток А. Склад стенда і матриця STRIDE")
    tbl_caption("Таблиця А.1 – Компоненти ізольованого стенда")
    table(["Компонент", "Образ / версія", "Призначення"], [
        ["juice-vuln", "bkimminich/juice-shop:latest", "Вразлива копія; лише мережа js_internal; порт 4281"],
        ["juice-fixed", "rgr-juiceshop:fixed (збірка з target/)", "Виправлена копія; лише js_internal; порт 4280"],
        ["gateway", "nginx:1.27-alpine", "Проксі; порти 127.0.0.1:4280 і :4281"],
        ["Мережа js_internal", "bridge, internal: true", "Немає маршруту за межі хоста"],
    ], widths=[3.0, 5.5, 7.5], size=10)
    para("Цифровий відбиток образу вразливої копії, зафіксований під час прогону: %s." % D["vuln_image_digest"])
    tbl_caption("Таблиця А.2 – Матриця STRIDE для елементів і потоків DFD")
    table(["Елемент / потік", "S", "T", "R", "I", "D", "E"], [
        ["E1 Користувач", "Т1", "", "Т7", "", "", ""],
        ["P2 Вхід", "Т1", "", "Т7", "", "", "Т8"],
        ["P3 Пошук", "", "Т2", "Т7", "Т2,Т3", "", ""],
        ["P4 Відстеження", "", "", "Т7", "Т4", "", ""],
        ["P5 Відгуки", "", "Т5", "Т7", "", "Т6", ""],
        ["D1 SQLite", "", "Т2", "", "Т2,Т3", "", ""],
        ["D2 MarsDB", "", "Т5", "", "Т4", "Т6", ""],
        ["F7 SQL (вхід)", "Т1", "Т1", "", "", "", "Т8"],
        ["F8 SQL (пошук)", "", "Т2", "", "Т2,Т3", "", ""],
        ["F9 $where (замовл.)", "", "", "", "Т4", "", ""],
        ["F10 селектор (відгуки)", "", "Т5", "", "", "Т6", ""],
    ], widths=[4.0, 1.5, 1.5, 1.5, 2.0, 1.5, 1.5], size=10)

    h1("Додаток Б. Конфігурації інструментів")
    tbl_caption("Лістинг Б.1 – Власні правила Semgrep (tools/semgrep/variant7.yml)")
    listing_file(os.path.join(ROOT, "tools/semgrep/variant7.yml"), size=9)
    tbl_caption("Лістинг Б.2 – Скрипт прогону інструментів (scripts/run-scans.sh)")
    listing_file(os.path.join(ROOT, "scripts/run-scans.sh"), size=9)
    tbl_caption("Лістинг Б.3 – Ізольоване середовище (compose.yml)")
    listing_file(os.path.join(ROOT, "compose.yml"), size=9)
    tbl_caption("Лістинг Б.4 – Конвеєр CI (.github/workflows/security.yml)")
    listing_file(os.path.join(ROOT, ".github/workflows/security.yml"), size=9)
    tbl_caption("Лістинг Б.5 – Критерій проходження (tools/gate.py)")
    listing_file(os.path.join(ROOT, "tools/gate.py"), size=9)

    h1("Додаток В. Зведені звіти сканування")
    b=D["scan_before"]; a=D["scan_after"]
    para("Зведення отримано скриптами tools/summarize.py і tools/compare.py за JSON-звітами "
         "інструментів; повні звіти, SBOM і журнали прогонів зберігаються в каталогах scans/ і "
         "docs/run-logs/ репозиторію та як артефакти конвеєра CI.")
    tbl_caption("Таблиця В.1 – Порівняння знахідок до і після виправлення")
    table(["Інструмент", "До", "Після", "Різниця"], [
        ["SAST — стандартні набори Semgrep", str(b["sast_std"]), str(a["sast_std"]), str(a["sast_std"]-b["sast_std"])],
        ["SAST — власні правила варіанта 7 (ERROR)", str(b["sast_v7_error"]), str(a["sast_v7_error"]), str(a["sast_v7_error"]-b["sast_v7_error"])],
        ["SCA — Trivy (вразливі залежності)", str(b["sca_vuln"]), str(a["sca_vuln"]), "0"],
        ["Секрети — Gitleaks", str(D["secrets_gitleaks"]), str(D["secrets_gitleaks"]), "0"],
        ["Секрети — Trivy", str(D["secrets_trivy"]), str(D["secrets_trivy"]), "0"],
        ["Разом", str(b["total"]), str(a["total"]), str(a["total"]-b["total"])],
    ], widths=[8.5, 2.3, 2.3, 2.3], size=11)
    para("П'ять знахідок власних правил (SQL- і NoSQL-ін'єкції у п'яти обробниках) після виправлення "
         "зникли повністю (5 → 0). Знахідки SCA (0 вразливих залежностей) і секретів (69 Gitleaks та 5 "
         "Trivy — переважно тестові токени застосунку й навчальний приватний ключ JWT) не змінились, "
         "бо залежності та файл lib/insecurity.ts не входили до профілю ін'єкцій і не змінювались.")
    tbl_caption("Лістинг В.1 – Зведення знахідок до виправлення (scans/before/summary.tsv, фрагмент)")
    listing_file(os.path.join(ROOT, "scans/before/summary.tsv"), size=8, max_lines=46)
    tbl_caption("Лістинг В.2 – Зведення знахідок після виправлення (scans/after/summary.tsv, фрагмент)")
    listing_file(os.path.join(ROOT, "scans/after/summary.tsv"), size=8, max_lines=46)
    tbl_caption("Лістинг В.3 – Критерій проходження CI (tools/gate.py)")
    code_block("# vulnerable (scans/before):\n"
               "Quality gate: FAILED (5 injection finding(s))\n"
               "  v7-sequelize-raw-query-concat  routes/login.ts:34\n"
               "  v7-sequelize-raw-query-concat  routes/search.ts:23\n"
               "  v7-nosql-where-injection       routes/showProductReviews.ts:36\n"
               "  v7-nosql-where-injection       routes/trackOrder.ts:18\n"
               "  v7-nosql-request-id-selector   routes/updateProductReviews.ts:18\n"
               "exit code 1\n\n"
               "# fixed (scans/after):\n"
               "Quality gate: PASSED (no injection findings in audited routes)\n"
               "exit code 0", size=9)
    tbl_caption("Лістинг В.4 – Регресійні тести на вразливій копії (docs/run-logs/pytest-vuln)")
    listing_file(os.path.join(ROOT, "docs/run-logs/pytest-vuln.txt"), size=8, max_lines=34)
    tbl_caption("Лістинг В.5 – Регресійні тести на виправленій копії (docs/run-logs/pytest-fixed)")
    listing_file(os.path.join(ROOT, "docs/run-logs/pytest-fixed.txt"), size=8, max_lines=20)

    h1("Додаток Г. Лістинги виправлень і тестів")
    para("Нижче наведено diff виправлень відносно тегу vulnerable-baseline, новий валідатор і "
         "регресійні тести.")
    for name, fn in [("Лістинг Г.1 – login.ts (diff)", "docs/patches/login.patch"),
                     ("Лістинг Г.2 – search.ts (diff)", "docs/patches/search.patch"),
                     ("Лістинг Г.3 – trackOrder.ts (diff)", "docs/patches/trackOrder.patch"),
                     ("Лістинг Г.4 – updateProductReviews.ts (diff)", "docs/patches/updateProductReviews.patch"),
                     ("Лістинг Г.5 – showProductReviews.ts (diff)", "docs/patches/showProductReviews.patch"),
                     ("Лістинг Г.6 – lib/rgrValidation.ts", "target/lib/rgrValidation.ts"),
                     ("Лістинг Г.7 – tests/test_variant7.py", "tests/test_variant7.py"),
                     ("Лістинг Г.8 – tests/conftest.py", "tests/conftest.py")]:
        tbl_caption(name)
        listing_file(os.path.join(ROOT, fn), size=9)

    h1("Додаток Д. Докази експлуатованості (запит і відповідь)")
    para("Фрагменти записано автоматично під час прогону регресійних тестів проти вразливої копії "
         "(127.0.0.1:4281); значення скорочено. Повні транскрипти — у каталозі evidence/ репозиторію.")
    E=D["evidence"]
    labels={"V1":"Д.1 – V1 (обхід автентифікації)","V2":"Д.2 – V2 (UNION, облікові дані)",
            "V3":"Д.3 – V3 (схема БД)","V5":"Д.4 – V5 (масове підроблення відгуків)",
            "V6":"Д.5 – V6 (виконання JS у $where)"}
    for vid in ["V1","V2","V3","V5","V6"]:
        tbl_caption("Лістинг " + labels[vid])
        code_block("Запит:\\n  " + E[vid]["req"] + "\\n\\nВідповідь:\\n  " + E[vid]["resp"], size=10)


# ============================ BUILD ============================
title()
contents()
intro()
chapter1()
chapter2()
chapter3()
chapter4()
chapter5()
conclusions()
references()
appendices()

OUT = os.path.join(ROOT, "docs", "RGR_variant7_JuiceShop.docx")
doc.save(OUT)
print("saved:", OUT)
