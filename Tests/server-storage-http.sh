#!/usr/bin/env bash
# Запускать при работающем локальном сервере. Создает два тестовых аккаунта.
set -euo pipefail
base=http://127.0.0.1:5080
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
suffix="$(date +%s)_${RANDOM}"
first="storage_a_$suffix"
second="storage_b_$suffix"
password='StorageTest18!'
response="$work/response"
request() {
    local expected="$1" label="$2" actual
    shift 2
    actual=$(curl -sS --max-time 120 -o "$response" -w '%{http_code}' "$@")
    if [[ "$actual" != "$expected" ]]; then
        printf 'FAIL: %s: ожидался %s, получен %s\n' "$label" "$expected" "$actual" >&2
        exit 1
    fi
    printf 'OK: %s (%s)\n' "$label" "$actual"
}
extract() {
    sed -n "s/.*\"$1\":\"\([^\"]*\)\".*/\1/p" "$response"
}
for login in "$first" "$second"; do
    request 201 "Регистрация $login" -H 'Content-Type: application/json' \
        -d "{\"login\":\"$login\",\"password\":\"$password\"}" "$base/api/auth/register"
done
request 200 'Вход первого пользователя' -H 'Content-Type: application/json' \
    -d "{\"login\":\"$first\",\"password\":\"$password\"}" "$base/api/auth/login"
token1=$(extract token)
request 200 'Вход второго пользователя' -H 'Content-Type: application/json' \
    -d "{\"login\":\"$second\",\"password\":\"$password\"}" "$base/api/auth/login"
token2=$(extract token)
[[ "$token1" =~ ^[0-9A-Fa-f]{64}$ && "$token2" =~ ^[0-9A-Fa-f]{64}$ ]]
auth1="Authorization: Bearer $token1"
auth2="Authorization: Bearer $token2"
printf '%s' 'Q0NXMQEBEBESExQVFhcYGRobHB0eHyAhIiMkJSYnI4eNJfJiH3dkDd3q2DAxfcsJrN1DwIr3XAIKvUYloME4eZnpEPDnJwAgDGWkExPw' | base64 -d > "$work/input.enc"
request 401 'Список без токена' "$base/api/files"
request 401 'Загрузка без токена' -H 'Content-Type: application/octet-stream' --data-binary "@$work/input.enc" "$base/api/files?name=test.txt"
request 415 'Неверный Content-Type' -H "$auth1" -H 'Content-Type: text/plain' --data-binary "@$work/input.enc" "$base/api/files?name=test.txt"
request 400 'Некорректное имя' -H "$auth1" -H 'Content-Type: application/octet-stream' --data-binary "@$work/input.enc" "$base/api/files?name=..%2Ftest.txt"
request 400 'Слишком короткий контейнер' -H "$auth1" -H 'Content-Type: application/octet-stream' --data-binary 'short' "$base/api/files?name=test.txt"
request 201 'Загрузка RC5-контейнера' -H "$auth1" -H 'Content-Type: application/octet-stream' --data-binary "@$work/input.enc" "$base/api/files?name=test.txt"
id=$(extract id)
[[ "$id" =~ ^[0-9a-f]{32}$ ]]
request 200 'Список владельца' -H "$auth1" "$base/api/files"
grep -Fq "$id" "$response"
grep -Fq '"size":78' "$response"
request 200 'Список второго пользователя' -H "$auth2" "$base/api/files"
[[ $(cat "$response") == '[]' ]]
request 404 'Чужое скачивание' -H "$auth2" "$base/api/files/$id"
request 404 'Чужое удаление' -X DELETE -H "$auth2" "$base/api/files/$id"
request 200 'Скачивание владельцем' -H "$auth1" "$base/api/files/$id"
cmp "$work/input.enc" "$response"
printf 'OK: скачанный контейнер совпадает побайтово\n'
request 204 'Удаление владельцем' -X DELETE -H "$auth1" "$base/api/files/$id"
request 404 'Скачивание после удаления' -H "$auth1" "$base/api/files/$id"
request 200 'Список после удаления' -H "$auth1" "$base/api/files"
[[ $(cat "$response") == '[]' ]]
printf 'Все HTTP-тесты файлового хранилища пройдены.\n'
