<div align="center">

# Zapret GUI

**Графическая оболочка для [zapret2](https://github.com/bol-van/zapret2) — обход блокировок в один клик**

[![Release](https://img.shields.io/github/v/release/Vitobeyondly/Zapret2-GUI?style=for-the-badge&color=2ea8ff&label=версия)](https://github.com/Vitobeyondly/Zapret2-GUI/releases/latest)
[![Downloads](https://img.shields.io/github/downloads/Vitobeyondly/Zapret2-GUI/total?style=for-the-badge&color=3ddc97&label=скачиваний)](https://github.com/Vitobeyondly/Zapret2-GUI/releases)
![Platform](https://img.shields.io/badge/Windows-10%20%7C%2011-0078d4?style=for-the-badge&logo=windows&logoColor=white)
![Go](https://img.shields.io/badge/Go-WebView2-00add8?style=for-the-badge&logo=go&logoColor=white)

<img src="docs/img/home.jpg" alt="Главная" width="880">

</div>

---

## Установка

1. Скачайте `ZapretGUI_V*.zip` из [Releases](https://github.com/Vitobeyondly/Zapret2-GUI/releases/latest).
2. Распакуйте в папку **без кириллицы и пробелов в пути** (например `C:\Zapret`).
3. Запустите `ZapretGUI.exe` — приложение запросит права администратора (нужны для WinDivert).
4. Выберите стратегию → **Запустить**. Если не работает — вкладка **BlockCheck**.

## Telegram-прокси

<div align="center">
<img src="docs/img/telegram.jpg" alt="Telegram-прокси" width="620">
</div>

1. Вкладка **Telegram** → **Запустить**.
2. **Добавить в Telegram** (или **Копировать** ссылку `tg://proxy?...`).

**Рекомендация:** если прокси добавлен, но Telegram не подключается или медиа подвисают, попробуйте включить или выключить **HTTP/2** и **TLS** в блоке Cloudflare — у каждого провайдера работает по-разному.

## Если что-то не работает

- **Антивирус удалил `winws2.exe`** — восстановите из карантина и добавьте папку в исключения.
- **Защитник ругается на автозапуск** — exe не подписан; добавьте в исключения.
- **Медиа в Telegram подвисают** — снимите галочку «Мультиплексирование медиа (HTTP/2)».
- **Не стартует** — проверьте, что путь без кириллицы и запущен от администратора.

## Благодарности

- [Flowseal/tg-ws-proxy](https://github.com/Flowseal/tg-ws-proxy) — TG WS-прокси и идея с bat-настройками
- [bol-van/zapret2](https://github.com/bol-van/zapret2) — Zapret2

<sub>Проект не связан с авторами zapret. Используйте на свой риск.</sub>
