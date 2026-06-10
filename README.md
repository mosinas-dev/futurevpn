# futurevpn

Реализация туннельного протокола **ГРАНЬ/1** — учебный проект по протокольной инженерии.

Бинари:

- `gran-client` — клиент (macOS, Windows).
- `gran-server` — сервер (Linux).
- `gran-keygen` — генерация долгоиграющих ключей.

Спецификация протокола: [`spec/SPEC.md`](spec/SPEC.md).

## Быстрый старт

```
make build
./bin/gran-keygen > peer.yaml
```

## Разработка

```
make test        # все тесты
make bench       # бенчмарки
make lint        # go vet
```

TDD-цикл: тест → реализация → рефакторинг. Коммиты — атомарные логические единицы.
