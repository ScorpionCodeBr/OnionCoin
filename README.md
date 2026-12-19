# Onion-Cash — Starter Kit para Google Antigravity

Pacote inicial limpo e autossuficiente do protocolo **Onion-Cash** (`UTXO_ONION_STREAM` + `Chrono-Bond BFT`), estruturado para desenvolvimento assistido por agentes no **Google Antigravity**.

## Estrutura do Projeto

```text
onion-cash/
├── AGENTS.md                         # Regras permanentes e invariantes (carregado automaticamente pelo Antigravity)
├── README.md                         # Guia rápido de uso e prompt inicial
├── .gitignore                        # Regras de exclusão para Python, Rust e IDEs
├── docs/
│   └── SPEC.md                       # Especificação técnica consolidada + auditoria adversarial
└── reference/
    └── onion_bft_prototype_v2.py     # Oráculo executável em Python (6 testes adversariais + benchmark)
```

## Como Começar

1. Extraia este pacote e inicialize o versionamento Git:
   ```bash
   cd onion-cash
   git init
   git add .
   git commit -m "chore: initial Onion-Cash spec, AGENTS rules and Python oracle v2"
   ```
2. Valide o oráculo localmente (Python 3.9+, sem dependências externas):
   ```bash
   python reference/onion_bft_prototype_v2.py
   ```
3. Abra a pasta `onion-cash` no **Google Antigravity** (Desktop/CLI ou suba para o GitHub e anexe nos Remote Agents).
4. Cole o prompt inicial abaixo em modo **Plan**:

```text
Leia `AGENTS.md` e `docs/SPEC.md` integralmente. Em seguida, execute `python reference/onion_bft_prototype_v2.py` no terminal para validar a linha de base e registrar o benchmark atual.

Antes de criar qualquer código em Rust, produza um Implementation Plan detalhando:
1. Estrutura do workspace Cargo e dependências mínimas (priorizando BLAKE3 nativo e assinaturas Schnorr/secp256k1).
2. Mapeamento 1:1 das máquinas de estado de `UTXO_ONION_STREAM` e `Chrono-Bond BFT` (incluindo Inactivity Leak e slashing determinístico).
3. Plano de testes cobrindo os mesmos 6 cenários adversariais do protótipo Python + benchmark com Criterion.

Aguarde minha aprovação do plano antes de criar os arquivos `.rs`.
```
