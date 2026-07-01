# futurevpn

Реализация туннельного протокола **ГРАНЬ/1** — учебный проект протокола обмена данными.

Бинари:

- `gran-client` — клиент (macOS, Windows).
- `gran-server` — сервер (Linux).
- `gran-keygen` — генерация долгоиграющих ключей.

Спецификация протокола: [`spec/SPEC.md`](spec/SPEC.md).

## Быстрый старт

```
make build
./bin/gran-keygen > server-id.yaml
./bin/gran-keygen > client-id.yaml
```

`private` из каждой идентичности идёт в свой конфиг, `public` — в конфиг
противоположной стороны. Шаблоны: [`examples/`](examples).

Сервер (Linux; нужны `CAP_NET_ADMIN` и `/dev/net/tun`):

```
sudo ./bin/gran-server-linux-amd64 -config server.yaml
```

Клиент (macOS; создание `utun` требует root):

```
sudo ./bin/gran-client-darwin-arm64 -config client.yaml
```

Флаг `-debug` включает подробный лог: отброшенные пакеты, отсутствующие
маршруты, попытки подмены адреса.

Каждый пир в конфиге сервера объявляет `address` — внутренний адрес или
подсеть. Это одновременно маршрут к нему и единственный источник, который
сервер от него примет.

## Разработка

```
make test        # все тесты
make bench       # бенчмарки
make lint        # go vet
```

TDD-цикл: тест → реализация → рефакторинг. Коммиты — атомарные логические единицы.

Серверная часть собирается только под Linux, клиентская — под macOS и
Windows, поэтому платформенный код проверяется кросс-компиляцией:

```
GOOS=linux go vet ./...
GOOS=windows go build ./...
```
