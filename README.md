# ORB AUTH

**Модуль идентификации, аутентификации и авторизации пользователей для микрофреймворка ORB**

[![PHP](https://img.shields.io/badge/PHP-%3E%3D%208.4-777BB4?logo=php&logoColor=white)](https://www.php.net/)
[![License](https://img.shields.io/badge/License-GPL--3.0--only-blue.svg)](LICENSE)
[![JWT](https://img.shields.io/badge/Auth-JWT%20%2F%20Refresh-informational.svg)](#сценарий-работы-с-токенами)
[![PDO](https://img.shields.io/badge/DB-PDO%20%2F%20MySQL-informational.svg)](#таблицы-бд)

> Сервис на JWT-токенах: access-токен открывает защищённые маршруты, refresh-токен обновляет пару токенов.
> В «усиленном» режиме (`hard`) для каждого пользователя генерируется индивидуальный секретный ключ подписи.

---

## Содержание

- [О модуле](#о-модуле)
- [Возможности](#возможности)
- [Требования](#требования)
- [Установка](#установка)
- [Таблицы БД](#таблицы-бд)
- [Архитектура](#архитектура)
- [Сценарий работы с токенами](#сценарий-работы-с-токенами)
- [Пример использования](#пример-использования)
- [Структура проекта](#структура-проекта)
- [Безопасность и ограничения](#безопасность-и-ограничения)
- [Лицензия](#лицензия)

---

## О модуле

Модуль **идентификации, аутентификации и авторизации** пользователей для микрофреймворка **ORB** (`f16inkin/orb-engine`).

Сервис построен вокруг **JWT-токенов**: access-токен (JWT) используется для доступа к защищённым маршрутам, refresh-токен — для обновления пары токенов. Поддерживается «усиленный» режим (`hard`), при котором для каждого пользователя генерируется индивидуальный секретный ключ подписи.

## Возможности

- **Идентификация** — поиск учётной записи по имени пользователя (`Identification`, `AccountFactory`);
- **Аутентификация** — проверка пары логин/пароль (`password_verify`), автоматическое перехеширование пароля при смене параметров хеширования (`password_needs_rehash`);
- **Авторизация** — PSR-15 middleware, проверяющее access-JWT из заголовка `Authorization` (`firebase/php-jwt`);
- **Refresh-токены** — UUID4, хранятся в таблице `refresh_tokens`, передаются в http-only cookie (`CookieService`);
- **Секретные ключи** — общий ключ из конфига или индивидуальные ключи пользователей в файловом хранилище (`SecretKeyService`);
- **Валидация входных данных** — `CredentialsValidatorMiddleware` + `AuthErrors`;
- **Конфигурация через DI** — `Configurator` читает `configs/auth.php`, поддерживается `php-di/php-di`.

## Требования

- PHP **8.4** (`strict_types`, типизированные свойства; проверено на 8.4.19, зависимости из `composer.lock` требуют не ниже 8.3);
- MySQL 8 (доступ через PDO: `ext-pdo`, драйвер `pdo_mysql`);
- расширения PHP:
  - `ext-pdo`;
  - `ext-sodium`;
  - `ext-mbstring`;
  - `ext-simplexml`.
- зависимости из `composer.json`:
  - `f16inkin/orb-engine` `^2.0.5` (транзитивно: `league/route` `^5.1`, `laminas/laminas-diactoros` `^3.10.0`, `laminas/laminas-httphandlerrunner` `^2.15.0`, `ramsey/uuid` `^4.7`, `tecnickcom/tcpdf` `^7.0.29`)
  - `firebase/php-jwt` `^7.0`
  - `league/container` `^4.2`
  - `php-di/php-di` `^7.0`

## Установка

### 1. Проверка окружения

```bash
php -v          # PHP 8.4
php -m          # должны присутствовать pdo, pdo_mysql, sodium, mbstring, simplexml
composer --version
```

### 2. Установка

```bash
composer require f16inkin/orb-auth
```

### 3. Каталог секретных ключей

В `hard`-режиме `SecretKeyService` сохраняет индивидуальные ключи в каталог `keysStorage` из `configs/auth.php` (по умолчанию — `$_SERVER['DOCUMENT_ROOT'].'/../storage/auth/keys'`). Каталог нужно создать заранее и дать веб-серверу права на запись:

```bash
mkdir -p "$DOCUMENT_ROOT/../storage/auth/keys"
chmod 775 "$DOCUMENT_ROOT/../storage/auth/keys"
```

### 4. Подключение к БД — `configs/database.php`

`MySQLDbConnector` читает `$_SERVER['DOCUMENT_ROOT'].'/../configs/database.php'`; файл должен возвращать массив с ключами `db_host`, `db_port`, `db_name`, `db_charset`, `db_user`, `db_pass`:

```php
<?php

declare(strict_types=1);

return [
    'db_host'    => 'localhost',
    'db_port'    => 3306,
    'db_name'    => '',
    'db_charset' => 'utf8mb4',
    'db_user'    => 'root',
    'db_pass'    => '',
];
```

`configs/database.php` в репозиторий не входит — создайте его при развёртывании.

### 5. Таблицы БД

```sql
CREATE TABLE user_accounts (
    user_accounts_id            VARCHAR(36)  NOT NULL PRIMARY KEY,
    user_accounts_user_name     VARCHAR(20)  NOT NULL,
    user_accounts_password_hash VARCHAR(255) NOT NULL,
    user_accounts_secret_key    VARCHAR(255) NOT NULL,
    user_accounts_create_date   INT          NOT NULL,
    user_accounts_update_date   INT          NULL
) ENGINE = InnoDB;

CREATE TABLE refresh_tokens (
    refresh_tokens_token      VARCHAR(36) NOT NULL PRIMARY KEY,
    refresh_tokens_account_id VARCHAR(36) NOT NULL,
    refresh_tokens_created    INT         NOT NULL,
    refresh_tokens_expires    INT         NOT NULL
) ENGINE = InnoDB;
```

> Схема — ориентир, восстановленный по запросам `Identification`, `Authentication` и `TokenService` (колонки см. в разделе «Таблицы БД»); типы и длины полей можно скорректировать под проект.

### 6. Точка входа и автозагрузка

`Configurator` читает `configs/auth.php` относительно текущего рабочего каталога, поэтому в точке входа нужно перейти в корень проекта и подключить автозагрузку:

```php
<?php

declare(strict_types=1);

const PROJECT_ROOT = __DIR__;
chdir(PROJECT_ROOT);

require PROJECT_ROOT.'/vendor/autoload.php';
```

### 7. Конфигурация модуля

- `configs/auth.php` — параметры JWT, хеширования пароля, секретных ключей и refresh-токенов (см. таблицу ниже);
- `configs/dependencies.php` — определения PHP-DI (см. ниже).

### Конфигурация `configs/auth.php`

| Параметр | Назначение | Значение по умолчанию |
|---|---|---|
| `keysStorage` | Каталог файлов индивидуальных секретных ключей (`hard`-режим) | `$_SERVER['DOCUMENT_ROOT'].'/../storage/auth/keys'` |
| `secretKey` | Общий секретный ключ (когда `hard = false`) | `'baseSecretKey'` |
| `algorithm` | Путь к описанию алгоритма (в текущей реализации не используется) | `'configs/auth/algorithm'` |
| `permittedChars` | Набор символов для генерации секретного ключа | `'0123456789abcdefghijklmnopqrstuvwxyz'` |
| `jwtHeaderAlgorithm` | Алгоритм подписи JWT | `'HS256'` |
| `jwtPayload` | Значения payload по умолчанию (`iss`, `sub`, `aud`, `exp`, `nbf`, `iat`, `jti`) | `iss`/`aud` — `$_SERVER['HTTP_HOST']`, `exp` — `time() + 84600`, `nbf`/`iat` — `time()` |
| `passwordHashParams` | Параметры `password_hash()` | `algo` — `PASSWORD_BCRYPT`, `options.cost` — `6` |
| `refreshParams.expires` | Время жизни refresh-токена (Unix timestamp) | `time() + 84600` |

Доступ к параметрам — через свойства `Configurator` (магические `__get`/`__set`); обращение к неизвестному свойству бросает `UnknownPropertyException`.

### Конфигурация `configs/dependencies.php`

```php
return [
    Configurator::class => DI\create()->constructor('configs', hard: true)
];
```

Параметр `hard` включает усиленный режим: при каждой аутентификации для пользователя генерируется новый случайный секретный ключ (`SecretKeyService::generateSecretKey()`), и токены подписываются/проверяются именно им.

> Для внедрения зависимостей репозиториев/сервисов, использующих `IConnector`, в контейнере необходимо зарегистрировать привязку `IConnector::class => DI\create(MySQLDbConnector::class)`.

## Таблицы БД

### `user_accounts`

| Колонка | Тип | Примечание |
|---|---|---|
| `user_accounts_id` | `varchar(36)` | PK, UUID |
| `user_accounts_user_name` | `varchar(20)` | имя пользователя (уникальность обеспечивается только кодом, UNIQUE-индекса в дампе нет) |
| `user_accounts_password_hash` | `varchar(255)` | хеш пароля (`password_hash`) |
| `user_accounts_secret_key` | `varchar(255)` | `NOT NULL`; в текущей реализации фактически не синхронизируется с файловым `SecretKeyService` |
| `user_accounts_create_date` | `int` | Unix timestamp создания аккаунта |
| `user_accounts_update_date` | `int NULL` | Unix timestamp обновления аккаунта |

### `refresh_tokens`

Используемые `TokenService` колонки: `refresh_tokens_account_id`, `refresh_tokens_token`, `refresh_tokens_created`, `refresh_tokens_expires`.

## Архитектура

### Идентификация — `src/Identification`

`Identification::identify(string $accountName): Account|false` — ищет запись в `user_accounts` по `user_accounts_user_name`. При наличии строки возвращает объект `Account`, собранный `AccountFactory` (маппинг колонок `user_accounts_*` в camelCase-свойства: `id`, `userName`, `passwordHash`, `secretKey`, `createDate`, `updateDate`).

### Аутентификация — `src/Authentication`

- `Credentials` — DTO учётных данных из тела запроса (`php://input`: `userName`, `userPassword`);
- `CredentialsValidatorMiddleware` — PSR-15 middleware: проверяет заполненность и допустимые символы (`/^[a-zA-Z0-9]+$/` для логина, `/^[a-zA-Z0-9!@#$%^&*()-_=+]+$/` для пароля); при ошибках возвращает `JsonResponse(406)` с `AuthErrors`, иначе кладёт `Credentials` в атрибут запроса `Credentials`;
- `Authentication::authenticate(Credentials $credentials): StructuredResponse` — результат:
  - `404` — учётной записи не существует;
  - `401` — пароль не верен;
  - `200` — пользователь аутентифицирован, тело ответа — `Account`.

  При успехе: при необходимости перехеширует пароль (`password_needs_rehash` → `UPDATE user_accounts`), а в `hard`-режиме генерирует новый секретный ключ пользователя. Токены этот метод не создаёт.

### Авторизация — `src/Authorization`

`AuthorizationMiddleware` (PSR-15):

1. Читает заголовок `Authorization: Bearer <token>`;
2. Извлекает `sub` (id аккаунта) из payload токена;
3. Получает секретный ключ через `SecretKeyService::getSecretKey($accountId)`;
4. Валидирует JWT через `Firebase\JWT\JWT::decode()`;
5. Кладёт в атрибуты запроса `AccountId` и `UserData` и передаёт управление дальше.

Ответы: `401` — нет заголовка `Authorization`; `406` — не найден секретный ключ; `400` — токен невалиден.

### Сервисы — `src/Services`

- `TokenService`:
  - `generateAccessToken(string $account): string` — формирует payload `JWTPayload` (`sub` — id аккаунта, `jti` — UUID4), подписывает секретным ключом (`jwtHeaderAlgorithm`, по умолчанию `HS256`);
  - `generateRefreshToken(string $account): string` — удаляет предыдущий refresh-токен аккаунта, генерирует UUID4 и сохраняет в `refresh_tokens` (время жизни — `refreshParams.expires`);
  - `refresh(string $token): StructuredResponse` — проверяет refresh-токен (наличие в БД и срок действия) и возвращает новую пару `AccessToken`/`RefreshToken` (`200`), иначе `401`.
- `SecretKeyService`:
  - `generateSecretKey(Account $account): string` — генерирует sha1-хеш из UUID4, имени пользователя и перемешанных `permittedChars`, сохраняет в файл `keysStorage/{accountId}`;
  - `getSecretKey(string $accountId): string|bool` — в `hard`-режиме читает файл ключа пользователя, иначе возвращает общий `secretKey` из конфига.
- `CookieService::set()` — устанавливает refresh-токен в cookie `refresh_token` (http-only, `SameSite=Lax`, срок 14 дней; путь, домен, `secure` передаются параметрами).

### Конфигурация — `src/Config`

- `Configurator` — загрузка `configs/auth.php` (`folder`, `file`, `hard`);
- `JWTPayload` — модель payload JWT (`iss`, `sub`, `aud`, `exp`, `nbf`, `iat`, `jti`, `userData`; `setUserData($key, $value)`).

### Аккаунт — `src/Account`

- `Account` — сущность с типизированными свойствами (`?string id`, `userName`, `passwordHash`, `secretKey`, `createDate`, `updateDate`) и магическими `__get`/`__set`; реализует `JsonSerializable` и отдаёт только `Id`, `UserName`, `CreateDate`, `UpdateDate` — `passwordHash` и `secretKey` в JSON не попадают;
- `AccountFactory::create(array $accountData): Account` — преобразует строку БД в объект, убирая префикс `user_accounts_` и приводя имена к camelCase.

## Сценарий работы с токенами

1. Клиент отправляет логин/пароль → `CredentialsValidatorMiddleware` → `Authentication::authenticate()`;
2. При успехе контроллер вызывает `TokenService::generateAccessToken($account->id)` и `generateRefreshToken($account->id)`, refresh-токен кладётся в http-only cookie через `CookieService::set()`;
3. Клиент обращается к защищённым маршрутам с `Authorization: Bearer <accessToken>` → `AuthorizationMiddleware` проверяет подпись и кладёт `AccountId`/`UserData` в атрибуты запроса;
4. По истечении access-токена клиент отправляет refresh-токен → `TokenService::refresh()` возвращает новую пару токенов.

## Пример использования

```php
$container = \F16inkin\ORB\Engine\Core\ContainerFactory::create();

$authentication = $container->get(\F16inkin\ORB\Auth\Authentication\Authentication::class);
$tokenService   = $container->get(\F16inkin\ORB\Auth\Services\TokenService::class);

// после валидации CredentialsValidatorMiddleware
$result = $authentication->authenticate($credentials);

if ($result->code === 200) {
    $accountId    = $result->body->id;
    $accessToken  = $tokenService->generateAccessToken($accountId);
    $refreshToken = $tokenService->generateRefreshToken($accountId);
    // refresh-токен — в http-only cookie
    \F16inkin\ORB\Auth\Services\CookieService::set($refreshToken, '/', 'localhost');
}
```

В обработчике защищённого маршрута после `AuthorizationMiddleware` доступны атрибуты запроса:

```php
$accountId = $request->getAttribute('AccountId');
$userData  = $request->getAttribute('UserData');
```

## Структура проекта

```
orb_auth/
├── configs/
│   ├── auth.php               # параметры модуля (JWT, хеширование, ключи, refresh)
│   └── dependencies.php       # определения PHP-DI (Configurator, hard-режим)
├── docs/
│   └── account-admin-plan.pdf # план доработок админки аккаунтов
├── src/
│   ├── Account/
│   │   ├── Account.php
│   │   └── AccountFactory.php
│   ├── Authentication/
│   │   ├── AuthErrors.php
│   │   ├── Authentication.php
│   │   ├── Credentials.php
│   │   └── CredentialsValidatorMiddleware.php
│   ├── Authorization/
│   │   └── AuthorizationMiddleware.php
│   ├── Config/
│   │   ├── Configurator.php
│   │   └── JWTPayload.php
│   ├── Identification/
│   │   └── Identification.php
│   └── Services/
│       ├── CookieService.php
│       ├── SecretKeyService.php
│       └── TokenService.php
├── user_accounts.sql          # дамп таблицы пользовательских учётных записей
├── index.php                  # точка входа: контейнер + Application + запрос
└── composer.json
```

## Безопасность и ограничения

- `Account::jsonSerialize()` исключает `passwordHash` и `secretKey` — чувствительные данные не попадают в тело `StructuredResponse`;
- в `hard`-режиме секретный ключ индивидуальный для пользователя и пересоздаётся при каждой аутентификации, что ограничивает срок жизни скомпрометированного ключа;
- refresh-токен хранится в http-only cookie (`CookieService`); для продакшена следует передавать `secure = true` и использовать HTTPS;
- **ограничения текущей реализации:**
  - `AuthorizationMiddleware` пока принимает полный токен (`$accessToken = $token`); разделение на `header.payload` (клиент) и `signature` (http-only cookie) с последующей склейкой зарезервировано в комментариях на будущее;
  - у `user_accounts_user_name` нет UNIQUE-индекса — уникальность имени обеспечивается только кодом; рекомендуется добавить индекс в БД;
  - колонка `user_accounts_secret_key` (`NOT NULL`) не синхронизируется с файловым `SecretKeyService`;
  - публичного API для создания/редактирования/удаления аккаунтов пока нет — план (`AccountRepository`, `AccountManager`) описан в `docs/account-admin-plan.pdf`;
  - `configs/database.php` в репозиторий не входит — его нужно создать при развёртывании.

## Лицензия

GPL-3.0-only (см. `LICENSE` и `composer.json`).
