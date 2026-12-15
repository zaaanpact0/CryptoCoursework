#!/usr/bin/env bash
# Запуск из корня проекта при работающем сервере.
set -euo pipefail
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
login="client_$(date +%s)_${RANDOM}"
password='ClientTest18!'
# Только демонстрационный ключ; не использовать для реальных файлов.
key='00112233445566778899AABBCCDDEEFF'
wrong='FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF'
printf 'CryptoCoursework test\n\x00\xff\x01' > "$work/source.bin"
dotnet build Client/Client.csproj --nologo
client() { dotnet run --no-build --project Client/Client.csproj; }
{ printf '1\n%s\n%s\n%s\n2\n%s\n%s\n0\n' "$login" "$password" "$password" "$login" "$password"; } | client > "$work/register.log"
grep -Fq 'Пользователь зарегистрирован.' "$work/register.log"
grep -Fq 'Вход выполнен.' "$work/register.log"
printf 'OK: регистрация и вход клиента\n'
for algorithm in 1 2; do
    { printf '2\n%s\n%s\n1\n%s\n%s\n%s\n0\n' "$login" "$password" "$work/source.bin" "$algorithm" "$key"; } | client > "$work/upload.log"
    id=$(sed -n 's/.*Файл загружен\. ID: \([0-9a-f]\{32\}\);.*/\1/p' "$work/upload.log" | tail -1)
    [[ "$id" =~ ^[0-9a-f]{32}$ ]]
    printf 'OK: загрузка алгоритмом %s\n' "$algorithm"
    { printf '2\n%s\n%s\n2\n%s\n%s\n0\n' "$login" "$password" "$id" "$wrong"; } | client > "$work/wrong.log"
    grep -Fq 'Неверный ключ или повреждённый контейнер. Файл не записан.' "$work/wrong.log"
    { printf '2\n%s\n%s\n3\n2\n%s\n%s\n%s\n0\n' "$login" "$password" "$id" "$key" "$work/restored-$algorithm.bin"; } | client > "$work/download.log"
    grep -Fq "ID: $id" "$work/download.log"
    grep -Fq 'Файл восстановлен:' "$work/download.log"
    cmp "$work/source.bin" "$work/restored-$algorithm.bin"
    printf 'OK: отказ с неверным ключом и побайтовое восстановление алгоритмом %s\n' "$algorithm"
    { printf '2\n%s\n%s\n4\n%s\ny\n3\n0\n' "$login" "$password" "$id"; } | client > "$work/delete.log"
    grep -Fq 'Файл удалён.' "$work/delete.log"
    grep -Fq 'Всего файлов: 0' "$work/delete.log"
    printf 'OK: удаление и пустой список\n'
done
printf 'Все сквозные тесты клиента пройдены.\n'
