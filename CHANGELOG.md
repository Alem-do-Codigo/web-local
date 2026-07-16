# Changelog

## Unreleased

## 0.1.3

- Ordenação ascendente e descendente das colunas Página, Porta, Processo e PID.
- Colunas separadas para o nome do processo e o PID.

## 0.1.2

- Estabilização do teste de scans concorrentes nos runners Node.js 24.

## 0.1.1

- Opções de CLI `--help`/`-h` e `--version`/`-v`.
- Publicação por GitHub Actions com Trusted Publishing (OIDC), sem token npm.

## 0.1.0

- Publicação npm sob o scope `@alemdocodigo/web-local`; o comando instalado
  mantém-se `web-local`.
- Descoberta de listeners no Windows, macOS e Linux, com enriquecimento seguro
  dos dados do processo.
- Probing HTTP/HTTPS em loopback com timeout, limite de resposta e deteção de
  páginas e APIs.
- Painel responsivo com atualização automática, estados de erro e ações
  **Abrir** e **Terminar**.
- Classificação por allowlist, revalidação da identidade e terminação limitada
  ao PID reconhecido com `SIGTERM`.
- Proteções de processos de sistema, Docker, WSL, WebLocal, processo pai e
  processos sem identidade ou assinatura confirmada.
- Bind em `127.0.0.1`, validação de `Host`/`Origin`, CSRF, CSP, cabeçalhos
  defensivos, sem CORS e sem exposição de linhas de comando na API.
- Testes dos parsers dos três sistemas, probing, classificação, identidade,
  revalidação, terminação, servidor, CSRF e interface.
- Pacote npm sem dependências de runtime, com comando `web-local`, suporte a
  Node.js 20+ e distribuição limitada aos ficheiros necessários.
- Licença MIT e metadados npm ligados ao repositório oficial.
