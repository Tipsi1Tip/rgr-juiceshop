# -*- coding: utf-8 -*-
# Content of the RGR report. Concatenated after build_report.py (shares its helpers/doc).

# ============================ TITLE PAGE ============================
def title():
    for t, b, sz in [("МІНІСТЕРСТВО ОСВІТИ І НАУКИ УКРАЇНИ", False, 12),
                     ("НАЦІОНАЛЬНИЙ ТЕХНІЧНИЙ УНІВЕРСИТЕТ УКРАЇНИ", False, 12),
                     ("«КИЇВСЬКИЙ ПОЛІТЕХНІЧНИЙ ІНСТИТУТ", False, 12),
                     ("імені ІГОРЯ СІКОРСЬКОГО»", False, 12),
                     ("Факультет інформатики та обчислювальної техніки", False, 12),
                     ("Кафедра інформатики та програмної інженерії", False, 12)]:
        para(t, bold=b, align="center", indent=False, size=sz)
    for _ in range(6):
        para("", indent=False)
    para("РОЗРАХУНКОВО-ГРАФІЧНА РОБОТА", bold=True, align="center", indent=False)
    para("з дисципліни «Безпека програмного забезпечення»", align="center", indent=False)
    para("на тему: «Аудит захищеності програмного застосунку»", align="center", indent=False)
    para("Варіант 7: OWASP Juice Shop (Node.js), профіль «ін'єкції»",
         bold=True, align="center", indent=False)
    for _ in range(5):
        para("", indent=False)
    p = doc.add_paragraph(); p.paragraph_format.alignment = 2  # right
    p.paragraph_format.line_spacing = 1.5
    for line, bold in [("Виконала:", False), ("студентка групи %s" % D["group"], False),
                       (D["student_full"], True), ("", False),
                       ("Перевірив:", False), ("ст. викладач кафедри ІПІ", False),
                       ("Соколовський В. В.", False)]:
        pp = doc.add_paragraph(); pp.paragraph_format.alignment = 2
        pp.paragraph_format.line_spacing = 1.5
        _set(pp.add_run(line), size=14, bold=bold)
    for _ in range(3):
        para("", indent=False)
    para("Київ – 2026", align="center", indent=False)


# ============================ CONTENTS ============================
def contents():
    h1("Зміст")
    items = [
        "ВСТУП", "РОЗДІЛ 1. ОПИС СИСТЕМИ ТА МОДЕЛЬ ЗАГРОЗ",
        "    1.1 Об'єкт аудиту та ізольоване розгортання", "    1.2 Активи",
        "    1.3 Діаграма потоків даних і межі довіри", "    1.4 Аналіз загроз за STRIDE",
        "    1.5 Дерево атак", "    1.6 Реєстр ризиків",
        "РОЗДІЛ 2. АВТОМАТИЗОВАНИЙ АНАЛІЗ", "    2.1 Конфігурація інструментів",
        "    2.2 Зведення знахідок", "    2.3 Тріаж знахідок",
        "    2.4 Конвеєр CI і критерій проходження",
        "РОЗДІЛ 3. РУЧНА ПЕРЕВІРКА ВРАЗЛИВОСТЕЙ", "    3.1 Методика перевірки",
        "    3.2 Підтверджені вразливості", "РОЗДІЛ 4. УСУНЕННЯ ВРАЗЛИВОСТЕЙ",
        "    4.1 Виправлення", "    4.2 Регресійні тести",
        "    4.3 Повторний прогін інструментів «до/після»",
        "РОЗДІЛ 5. РЕКОМЕНДАЦІЇ ТА ПЛАН УСУНЕННЯ ЗАЛИШКОВИХ РИЗИКІВ",
        "ВИСНОВКИ", "ПЕРЕЛІК ПОСИЛАНЬ",
        "ДОДАТОК А. СКЛАД СТЕНДА І МАТРИЦЯ STRIDE",
        "ДОДАТОК Б. КОНФІГУРАЦІЇ ІНСТРУМЕНТІВ",
        "ДОДАТОК В. ЗВЕДЕНІ ЗВІТИ СКАНУВАННЯ",
        "ДОДАТОК Г. ЛІСТИНГИ ВИПРАВЛЕНЬ І ТЕСТІВ",
        "ДОДАТОК Д. ДОКАЗИ ЕКСПЛУАТОВАНОСТІ (ЗАПИТ І ВІДПОВІДЬ)",
    ]
    for it in items:
        p = doc.add_paragraph(); p.paragraph_format.line_spacing = 1.5
        _set(p.add_run(it), size=14)
