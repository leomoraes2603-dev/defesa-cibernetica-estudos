# Segurança Cibernética Defensiva: Controles, Automação e Estudos Práticos

Repositório técnico dedicado a controles preventivos, detectivos e organizacionais de segurança cibernética defensiva. O projeto reúne documentação estruturada em camadas (*Defense in Depth*), cenários operacionais de resposta (*Blue Team*), scripts defensivos para monitoramento de integridade de arquivos (FIM) e auditoria de postura em endpoints, testes automatizados e reflexões práticas sobre operação segura.

## Estrutura do Projeto

```text
.
├── .gitignore
├── README.md
├── medidas_prevencao_defesa.docx
├── scripts/
│   ├── auditoria_defensiva.ps1
│   └── fim_integridade.py
└── tests/
    ├── baseline_exemplo.json
    ├── test_fim_integridade.py
    └── exemplo_monitorado/
        ├── inventario_hosts.txt
        └── politica_backup.txt
```

| Arquivo / Diretório | Descrição |
| :--- | :--- |
| [medidas_prevencao_defesa.docx](medidas_prevencao_defesa.docx) | Documento técnico completo com os pilares de proteção, cenários de resposta, estudos, reflexões, aprendizados e checklist de verificação defensiva. |
| [scripts/fim_integridade.py](scripts/fim_integridade.py) | Utilitário em Python (biblioteca padrão) para geração de baseline SHA-256 e verificação de integridade de diretórios e repositórios de backup. |
| [scripts/auditoria_defensiva.ps1](scripts/auditoria_defensiva.ps1) | Script PowerShell somente leitura por padrão para auditoria do Windows Defender Firewall e Microsoft Defender, com suporte opcional (`-AplicarBloqueioSmtp`) para bloqueio preventivo de saída SMTP. |
| [tests/test_fim_integridade.py](tests/test_fim_integridade.py) | Suíte de testes unitários (`unittest`) validando geração de baseline, verificação íntegra, detecção de modificações/remoções/adições e códigos de saída da CLI. |
| [tests/exemplo_monitorado/](tests/exemplo_monitorado/) | Arquivos de referência benignos utilizados na validação prática do monitoramento de integridade. |
| [tests/baseline_exemplo.json](tests/baseline_exemplo.json) | Linha de base SHA-256 gerada a partir do diretório de exemplo durante os testes. |

## Pilares de Prevenção e Defesa Abordados

1. **Antivírus (AV), EPP e EDR:**
   - Detecção em camadas: assinaturas/YARA, análise heurística, monitoramento comportamental de processos e arquivos e modelos de aprendizado de máquina.
   - Endurecimento operacional: *Tamper Protection*, *Controlled Folder Access*, contenção automatizada por isolamento de host e centralização de telemetria (Event Logs / Sysmon / EDR) em SIEM.
2. **Firewalls e Controles de Rede:**
   - Filtragem de saída (*egress filtering*): bloqueio de conexões SMTP diretas (portas TCP 25, 465 e 587) em estações comuns, uso obrigatório de proxy autenticado e DNS filtering/sinkholing.
   - Contenção lateral: firewall baseado em host restringindo SMB (445), RDP (3389) e WinRM (5985) entre estações, além de microssegmentação e isolamento da rede de backups.
3. **Sandboxing e Isolamento de Execução:**
   - Confinamento preventivo no endpoint (Windows Sandbox, microVMs e contêineres efêmeros), detonação dinâmica em *Secure Email Gateways* e isolamento de processos (ASR, SELinux e AppArmor).
   - Critérios rígidos para ambientes de estudo e laboratório: redes isoladas (*Host-Only*), canais host-convidado desabilitados e restauração por snapshots limpos.
4. **Conscientização do Usuário e Fator Humano:**
   - Treinamento contínuo contextualizado por área, simulações educativas sem cultura punitiva e botão único de reporte rápido integrado à equipe de segurança.
   - Controles técnicos complementares: MFA resistente a phishing (FIDO2/WebAuthn), gerenciadores de senhas corporativos e remoção de privilégios administrativos diários.
5. **Resiliência e Governança:**
   - Estratégia de backup `3-2-1-1-0` com cópia imutável/offline e validação periódica de restauração, *Application Allowlisting* (WDAC/AppLocker), gestão de privilégios (PAM/LAPS) e Plano de Resposta a Incidentes (IRP).

## Cenários Práticos de Defesa (Blue Team)

O material completo detalha o fluxo de detecção, atuação automática e resposta para três cenários recorrentes:

- **Cenário 1: Contenção de Alteração em Massa de Arquivos** (detecção comportamental no EDR, bloqueio por *Controlled Folder Access*, isolamento imediato do host e validação de backups imutáveis).
- **Cenário 2: Bloqueio de Canal de Saída Não Autorizado** (descarte por *egress filtering* na borda/host, bloqueio DNS, correlação no SIEM com criação de processos Sysmon e revogação de sessões).
- **Cenário 3: Triagem de Anexo Suspeito e Engenharia Social** (detonação em sandbox no gateway de e-mail, acionamento do botão de reporte pelo usuário, busca retroativa em caixas postais e proteção de conta via FIDO2).

## Como Utilizar os Scripts Defensivos

### 1. Monitoramento de Integridade de Arquivos e Backups (`scripts/fim_integridade.py`)

Requer **Python 3.12+** (utiliza apenas módulos da biblioteca padrão: `argparse`, `hashlib`, `json`, `pathlib`, `sys`).

Gerar a linha de base (baseline) SHA-256 de um diretório:

```bash
python scripts/fim_integridade.py baseline tests/exemplo_monitorado --saida tests/baseline_exemplo.json
```

Auditar o diretório em relação à linha de base salva:

```bash
python scripts/fim_integridade.py verificar tests/exemplo_monitorado --baseline tests/baseline_exemplo.json
```

Códigos de retorno da CLI:
- `0`: integridade confirmada (nenhum arquivo modificado, removido ou adicionado).
- `1`: erro de argumento ou caminho inválido.
- `2`: divergência detectada em relação ao baseline (detalhes impressos em JSON com as chaves `modificados`, `removidos` e `adicionados`).

### 2. Auditoria de Postura no Windows (`scripts/auditoria_defensiva.ps1`)

Executa em modo somente leitura por padrão para inspecionar os perfis do firewall local e os recursos ativos do Microsoft Defender:

```powershell
.\scripts\auditoria_defensiva.ps1
```

Para simular a criação da regra preventiva de bloqueio de saída SMTP antes de aplicá-la em ambiente controlado, utilize `-WhatIf`:

```powershell
.\scripts\auditoria_defensiva.ps1 -AplicarBloqueioSmtp -WhatIf
```

## Executando os Testes

Para rodar a suíte de testes unitários do projeto a partir da raiz do repositório:

```bash
python -m unittest discover -s tests -v
```

Os testes em `tests/test_fim_integridade.py` validam:
- Criação de baseline SHA-256 e verificação sem alterações (ignorando o próprio arquivo de baseline quando armazenado dentro da pasta monitorada).
- Detecção simultânea de arquivos modificados, removidos e adicionados.
- Códigos de saída da interface de linha de comando (`0` e `2`).

## Estudos, Reflexões e Aprendizados

- **Defesa em camadas e visibilidade de saída:** proteger apenas a entrada da rede cria uma falsa sensação de segurança; o controle rigoroso de tráfego de saída (*egress filtering*) e o monitoramento comportamental no endpoint são determinantes para conter comunicações e alterações não autorizadas.
- **Implantação gradual com foco operacional:** políticas restritivas (ASR, WDAC e regras estritas de firewall) devem passar por fase prévia de auditoria para mapear falsos positivos e evitar atritos que levem usuários a contornar controles.
- **Cultura não punitiva como sensor defensivo:** quando usuários reportam mensagens ou comportamentos suspeitos sem receio de punição, o tempo de detecção e contenção cai drasticamente.
- **Resiliência real depende de isolamento e teste:** identidade protegida por MFA FIDO2, menor privilégio e backups isolados/imutáveis validados por testes de restauração garantem continuidade mesmo diante de falhas pontuais.

## Escopo Defensivo

Todo o conteúdo deste repositório tem finalidade estritamente defensiva e educacional, voltado para prevenção, detecção, auditoria de integridade e resiliência operacional. Nenhuma ferramenta ou instrução ofensiva faz parte deste projeto.
