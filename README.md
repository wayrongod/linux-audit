# linux-audit

[English](README.en.md) | **Русский**

Небольшой Python-скрипт для быстрой проверки базовых настроек безопасности Linux.

Ничего не исправляет, только показывает потенциальные проблемы.

## Что проверяет

- конфиг SSH (root login, password auth, X11 forwarding)
- аккаунты с UID 0
- базовые проблемы в shadow
- пользователи в sudo/wheel
- слушающие порты
- world-writable файлы в temp-директориях
- статус firewall (ufw/iptables)

## Использование

```bash
python3 audit.py
```

Сохранить отчет в JSON:

```bash
python3 audit.py --json report.json
```

## Примечания

- Для чтения `/etc/shadow` и некоторых правил firewall могут понадобиться root-права.
- Проверялось на Ubuntu/Debian.
- Это учебный/портфолио-проект, не полноценный compliance-сканер.
