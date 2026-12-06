//! A rota generalizada de novo, antes de sair da máquina: o Beyla já troca por `*` o que não
//! parece palavra, mas uma rota dita pela aplicação, ou um caminho que escapou da heurística,
//! ainda pode levar um número, um CPF, um e-mail ou um token. Cada pedaço assim vira `{id}`; a
//! consulta (`?...`) e o fragmento (`#...`) nunca saem.

/// A rota com cada pedaço que identifica alguém, ou algo, trocado por `{id}`.
pub(crate) fn generalize(route: &str) -> String {
    let route = route.split(['?', '#']).next().unwrap_or("");
    if route.is_empty() {
        return String::new();
    }
    route.split('/').map(|part| if identifies(part) { "{id}" } else { part }).collect::<Vec<_>>().join("/")
}

/// Um pedaço que não é nome de rota: o curinga do Beyla, um número (com ou sem pontuação, como
/// um CPF ou um CEP), um UUID, um e-mail, um hexadecimal longo ou um token.
fn identifies(part: &str) -> bool {
    if part.is_empty() || (part.starts_with('{') && part.ends_with('}')) || (part.starts_with(':') && part.len() > 1) {
        return false;
    }
    if part == "*" || part == "**" || part.contains('@') || part.contains('%') {
        return true;
    }
    let digits = part.chars().filter(char::is_ascii_digit).count();
    // Só dígitos e pontuação: 123, 123.456.789-09, 01310-100, 2026-12-06.
    if digits > 0 && part.chars().all(|c| c.is_ascii_digit() || ".-_:,".contains(c)) {
        return true;
    }
    // Um UUID (com ou sem traços) ou um hexadecimal longo (um hash, um id do Mongo).
    let hex = part.chars().filter(|c| *c != '-').all(|c| c.is_ascii_hexdigit());
    if hex && digits > 0 && part.chars().filter(|c| *c != '-').count() >= 12 {
        return true;
    }
    // Um token: longo e com dígitos misturados às letras (base64, JWT, chaves).
    if part.len() >= 20 && digits > 0 && part.chars().all(|c| c.is_ascii_alphanumeric() || "-_.=~+".contains(c)) {
        return true;
    }
    // Um código com muitos dígitos no meio das letras: pedido12345, NF-000123.
    if digits >= 4 {
        return true;
    }
    // O que não é ASCII não é nome de rota que se escreva.
    !part.is_ascii()
}

#[cfg(test)]
mod tests {
    use super::generalize;

    #[test]
    fn numbers_documents_ids_mails_and_tokens_become_id() {
        let cases = [
            ("/frete/01310-100", "/frete/{id}"),
            ("/clientes/123.456.789-09/pedidos", "/clientes/{id}/pedidos"),
            ("/clientes/12345678909", "/clientes/{id}"),
            ("/pedidos/550e8400-e29b-41d4-a716-446655440000/itens/7", "/pedidos/{id}/itens/{id}"),
            ("/usuarios/maria.silva@exemplo.com.br", "/usuarios/{id}"),
            ("/usuarios/maria%40exemplo.com", "/usuarios/{id}"),
            ("/objetos/5f2b8c9e1a4d3e7f9b0c1d2e", "/objetos/{id}"),
            ("/reset/eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0In0", "/reset/{id}"),
            ("/notas/NF-000123", "/notas/{id}"),
            ("/frete/*", "/frete/{id}"),
            ("/api/v1/catalogo?busca=cpf123", "/api/v1/catalogo"),
            ("/api/v2/produtos/{sku}", "/api/v2/produtos/{sku}"),
            ("/user/:id/basket", "/user/:id/basket"),
            ("/checkout", "/checkout"),
            ("/", "/"),
            ("/pagamento.Gateway/Autorizar", "/pagamento.Gateway/Autorizar"),
            ("/cafe/maçã", "/cafe/{id}"),
            ("", ""),
        ];
        for (raw, want) in cases {
            assert_eq!(generalize(raw), want, "{raw}");
        }
    }
}
