#!/bin/sh
# Gera o par de chaves de lançamento do coletor (Ed25519).
#   packaging/gerar-chave.sh [diretório]     (por padrão, o diretório atual)
# Escreve lancamento.key (a privada: fica offline, com quem lança, e nunca entra em repositório
# nem em máquina de cliente) e lancamento.pub (a pública, 32 bytes em base64). A pública vai
# para packaging/lancamento.pub e é compilada no coletor (src/chave_de_lancamento.rs).
#
# Precisa de um OpenSSL 1.1.1 ou mais novo. O openssl do macOS é o LibreSSL, que não conhece
# Ed25519 ("Algorithm ed25519 not found"): lá, use o do Homebrew,
#   OPENSSL=$(brew --prefix openssl@3)/bin/openssl packaging/gerar-chave.sh
set -eu
openssl=${OPENSSL:-openssl}
dir=${1:-.}
key=$dir/lancamento.key pub=$dir/lancamento.pub
if [ -e "$key" ]; then
  echo "$key já existe: não é sobrescrita" >&2
  exit 1
fi
umask 077
"$openssl" genpkey -algorithm ed25519 -out "$key"
# A pública em DER tem 44 bytes: um cabeçalho fixo de 12 e os 32 da chave.
"$openssl" pkey -in "$key" -pubout -outform DER | tail -c 32 | base64 > "$pub"
chmod 0644 "$pub"
echo "privada: $key (guarde offline); pública: $pub"
