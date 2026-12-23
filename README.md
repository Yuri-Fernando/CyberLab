# 🛡️ CyberLab — laboratório de segurança ofensiva, defensiva e de Machine Learning, do pentest clássico ao Adversarial ML e à detecção de fraude por IA generativa

### Python 3.10 · NumPy · scikit-learn · pandas · SciPy · librosa · OpenCV · Pillow · Matplotlib/Plotly · Jupyter · Nmap · paramiko

![versão](https://img.shields.io/badge/vers%C3%A3o-v2.2.0-4a5563)
![python](https://img.shields.io/badge/python-3.10+-4a5563)
![testes](https://img.shields.io/badge/testes%20E2E-20%2F20%20passing-0a8a0a)
![license](https://img.shields.io/badge/license-MIT-4a5563)

## Status

🟡 **Em desenvolvimento — v2.2.0: frentes de Segurança Clássica (v1.0) e ML Security & IA Generativa (v2.x) implementadas, com suíte E2E de 20 testes passando; v2.3 (notebooks por módulo, Evidently/whylogs, fine-tuning de detectores) planejada.**

| Frente | Conteúdo | Status |
|--------|----------|--------|
| 🔓 **Segurança Clássica** (v1.0) | Reconhecimento, brute force, malware simulado, hardening | ✅ |
| 🤖 **ML Security & IA Generativa** (v2.x) | Adversarial ML, MLSecOps, deepfake/voice/text detection, governança | ✅ |

> ⚠️ **Uso educacional.** Toda execução ocorre em ambiente isolado, com dados sintéticos ou VMs Host-Only. Nenhum sistema real é alvo.

---

## Descrição / Contexto

**CyberLab** é um laboratório educacional que cobre o ciclo completo de segurança — **ataque, defesa, análise e governança** — em **duas frentes**: segurança clássica (pentest em laboratório) e segurança de Machine Learning / IA generativa.

Todo o código é **executável e testado de ponta a ponta** (`20/20` testes E2E passando). Os ataques e defesas de ML são implementados **do zero em NumPy/scikit-learn** — sem caixas-pretas — para deixar cada técnica transparente e auditável.

---

## 🧭 Origem do Projeto — por que este projeto existe

A superfície de ataque mudou. Hoje o alvo não é só a rede — é **o modelo de ML que decide crédito, fraude e malware**, e o **conteúdo sintético** (deepfake, voz clonada, phishing por LLM) que quebra a verificação tradicional. Casos como o **deepfake da Arup (US$ 25 milhões)** e o **vishing com voz clonada na LastPass** mostram que controles clássicos não seguram esse vetor.

O laboratório começou (v1.0, abril de 2026) como cibersegurança ofensiva/defensiva tradicional. A v2 demonstra, na prática, **como esses novos ataques funcionam e como defender** — cobrindo as principais áreas técnicas de **ML Security** e **Prevenção a Fraude / Governança de Risco de IA**.

📖 A narrativa completa está em [`docs/06_storytelling_v2.md`](docs/06_storytelling_v2.md).

---

## 🎯 Objetivo

- Demonstrar, em ambiente isolado, o ciclo ataque → defesa → análise → governança da segurança clássica;
- Implementar do zero, de forma auditável, as principais técnicas de ataque e defesa de modelos de ML;
- Detectar mídia sintética (voz, imagem, vídeo, texto e phishing gerados por IA) com técnicas explicáveis;
- Tornar executáveis frameworks de governança de risco de IA (NIST AI RMF, ISO/IEC 42001, EU AI Act);
- Manter tudo verificável por uma suíte E2E determinística.

---

## 🔬 Linha de Pesquisa / Desenvolvimento — capacidades técnicas

### 🤖 ML Security (Adversarial ML)

| Técnica | Módulo | O que faz |
|---------|--------|-----------|
| **Data Poisoning** | [`poisoning_attacks.py`](scripts/python/ml_security/poisoning_attacks.py) | Label flipping (indiscriminado/direcionado), backdoor/trojan |
| **Clean-Label Poisoning** | [`clean_label_poisoning.py`](scripts/python/ml_security/clean_label_poisoning.py) | **Feature collision** (Poison Frogs) — poison com rótulo correto que flipa o alvo |
| **Evasão FGSM + PGD** | [`adversarial_attacks.py`](scripts/python/ml_security/adversarial_attacks.py) | Exemplos adversariais white-box + ataque black-box por queries |
| **Transferability + Benchmark** | [`adversarial_transferability.py`](scripts/python/ml_security/adversarial_transferability.py) | Transferência entre modelos + curva de robustez + **gradient masking** |
| **Defesa Adversarial** | [`adversarial_defense.py`](scripts/python/ml_security/adversarial_defense.py) | Adversarial training, defensive distillation, detecção de anomalia, ensemble |
| **Watermarking + Activation Clustering** | [`model_watermarking.py`](scripts/python/ml_security/model_watermarking.py) | Prova de propriedade (anti-extração) + detecção de poisoning por clustering |
| **Model Extraction** | [`model_extraction.py`](scripts/python/ml_security/model_extraction.py) | Clonagem de modelo via API + membership inference |
| **Model Inversion** | [`model_inversion.py`](scripts/python/ml_security/model_inversion.py) | Reconstrução de dado de treino (privacy leakage) |
| **Differential Privacy** | [`differential_privacy.py`](scripts/python/ml_security/differential_privacy.py) | **DP-SGD do zero** com clipping + ruído; mede trade-off ε vs utilidade |
| **MLSecOps** | [`mlsecops_monitoring.py`](scripts/python/ml_security/mlsecops_monitoring.py) | Drift detection, malicious drift, audit log, incident response |

### 🎭 Detecção de Mídia Sintética & Forense

| Técnica | Módulo | O que faz |
|---------|--------|-----------|
| **Voice Cloning (features)** | [`audio_detector.py`](scripts/python/synthetic_media/audio_detector.py) | **MFCC/librosa reais** — centroid, bandwidth, ZCR discriminam voz sintética |
| **Anti-Spoofing (classificador)** | [`antispoofing.py`](scripts/python/synthetic_media/antispoofing.py) | Classificador **estilo ASVspoof** treinado em MFCC + **callback verification** |
| **Deepfake de Vídeo** | [`deepfake_video.py`](scripts/python/synthetic_media/deepfake_video.py) | Análise **temporal** (eye-blink, flicker) + proveniência **C2PA** |
| **Forense de Imagem** | [`image_forensics.py`](scripts/python/synthetic_media/image_forensics.py) | **ELA (Error Level Analysis)** localizado + análise de ruído + EXIF |
| **Phishing por IA** | [`phishing_detector.py`](scripts/python/synthetic_media/phishing_detector.py) | **Burstiness**, typosquatting/homoglyph de URL, **LLM-as-judge** |
| **Texto por LLM** | [`text_detector.py`](scripts/python/synthetic_media/text_detector.py) | Perplexidade, estilometria, padrões típicos de LLM |
| **Cadeia de Custódia** | [`forensic_evidence.py`](scripts/python/synthetic_media/forensic_evidence.py) | Chain of custody, hash SHA-256, laudo forense defensável |

### ⚖️ Governança de Risco de IA

| Framework | Módulo | O que faz |
|-----------|--------|-----------|
| **NIST AI RMF + ISO/IEC 42001** | [`ai_risk_assessment.py`](scripts/python/governance/ai_risk_assessment.py) | Assessment executável de maturidade + relatório priorizado |
| **Controles Antifraude + EU AI Act** | [`antifraud_controls.py`](scripts/python/governance/antifraud_controls.py) | Dupla autorização, hold bancário, callback + classificação de risco EU AI Act |

### 🔓 Segurança Clássica (v1.0)

Reconhecimento (Nmap) · Brute force (FTP/SMB/DVWA) · Ransomware & keylogger simulados · Análise de logs · Hardening & validação.

---

## 🏗️ Arquitetura

```mermaid
flowchart TB
    subgraph v1["Segurança Clássica (v1.0)"]
        direction LR
        r["Reconhecimento"] --> p["Preparação"] --> b["Brute force"] --> m["Malware simulado"]
        m --> l["Análise de logs"] --> d["Defesa"] --> val["Validação"]
    end
    subgraph v2["ML Security & IA Generativa (v2.x)"]
        direction LR
        mls["ml_security/"] ~~~ syn["synthetic_media/"] ~~~ gov["governance/"]
    end
    subgraph out["Validação e saída"]
        direction LR
        e2e["test_e2e_ml_security.py<br/>(20 testes)"] --> dash["generate_dashboard.py"] --> res["results/"]
    end
    v1 ~~~ v2
    v2 --> out
```

| Bloco | Detalhe |
|---|---|
| Segurança Clássica (v1.0) | notebooks + `scripts/python/{scanner, brute_force, logs_analyzer, malware/}` |
| `ml_security/` | ataques e defesas de modelos + MLSecOps |
| `synthetic_media/` | voz, imagem, vídeo, texto, phishing e cadeia de custódia |
| `governance/` | NIST AI RMF · ISO/IEC 42001 · EU AI Act |

Cada módulo de `scripts/python/` roda **standalone** (demo própria) e gera resultados em `results/`.

---

## ⚙️ Funcionamento

1. o laboratório clássico é percorrido pelos notebooks `0_SETUP` → `10_validacao_final`, em VMs Host-Only;
2. cada módulo de ML Security / mídia sintética / governança roda isoladamente sobre dados sintéticos e grava seus resultados em `results/`;
3. a suíte `scripts/test_e2e_ml_security.py` exercita todos os módulos de forma determinística;
4. `scripts/generate_dashboard.py` consolida os resultados em um painel PNG.

---

## 🧠 Verificação / Modelagem — frameworks de referência

| Framework | Aplicação no projeto |
|-----------|----------------------|
| **MITRE ATLAS** | Threat modeling do pipeline de ML — [`docs/04`](docs/04_ml_security_threat_model.md) |
| **OWASP ML Security Top 10** | Matriz de riscos implementados — [`docs/07`](docs/07_owasp_ml_security_top10.md) |
| **NIST AI RMF 1.0** | Assessment de governança (GOVERN/MAP/MEASURE/MANAGE) |
| **ISO/IEC 42001** | Controles de AI Management System |
| **EU AI Act** | Classificação de risco (proibido/alto/limitado/mínimo) — [`antifraud_controls.py`](scripts/python/governance/antifraud_controls.py) |

| Camada | O que prova | Resultado |
|---|---|---|
| `scripts/test_e2e_ml_security.py` | todos os módulos de ML Security, mídia sintética e governança executam e produzem o comportamento esperado | 20/20 testes passando (v2.2.0, segundo o CHANGELOG) |

---

## 🧪 Desenvolvimento Experimental

```mermaid
flowchart LR
    a["v1.0 (abr/2026)"] --> b["v2.0"] --> c["v2.1 (12/12 testes)"] --> d["v2.2 (20/20 testes)"]
```

| Versão | O que entrou |
|---|---|
| v1.0 | laboratório clássico (abr/2026) |
| v2.0 | seção ML Security & mídia sintética |
| v2.1 | ML Security completo, testado e com dashboard (12/12 testes) |
| v2.2 | cobertura ampliada: 7 novos módulos (20/20 testes) |

**Achados reais (não plantados), registrados no [CHANGELOG](CHANGELOG.md) da v2.1:**

- o teste E2E importava de `scripts/` em vez de `scripts/python/` — os testes nunca rodavam; corrigido;
- FGSM/PGD: `model.predict([X[i:i+1]])` gerava array 3D e impedia a avaliação de robustez; corrigido;
- o detector de drift usava MAPE, que dividia por média ~0 em dados centrados (falso positivo); substituído por effect size padronizado;
- `requirements.txt` listava `evidently-ai`, que não existe no PyPI com esse nome; removido junto com libs pesadas não usadas.

---

## 🛠️ Tecnologias

**Linguagem:** Python 3.10

**Ciência de dados / ML:** NumPy · pandas · SciPy · scikit-learn

**Mídia sintética:** librosa · soundfile · OpenCV · Pillow

**Visualização:** Matplotlib · seaborn · Plotly

**Notebooks:** Jupyter · JupyterLab · ipykernel

**Laboratório clássico:** python-nmap · paramiko · requests · cryptography (ransomware simulado) · pynput (keylogger simulado)

**Utilitários e testes:** python-dotenv · PyYAML · tqdm · tabulate · pytest

Os ataques adversariais (FGSM/PGD), DP-SGD, model extraction/inversion, membership inference e drift detection são implementados do zero; ART/Foolbox, Opacus/TensorFlow Privacy e Evidently/whylogs são citados só como referência de produção.

---

## 📊 Resultados reais (reproduzíveis)

```
DP-SGD Trade-off:        ε=8.99→acc=0.82  ...  ε=1.12→acc=0.82   (privacidade ↑, utilidade estável)
Model Inversion:         cos_sim=0.99 vs média real da classe    (HIGH leakage detectado)
Model Extraction:        97% de agreement com modelo-alvo         (clonagem bem-sucedida)
Voice Cloning:           natural=0.00 · sintético=1.00            (discriminação perfeita)
Image Forensics (ELA):   adulterada=0.70 · limpa=0.25             (splicing detectado)
Governança NIST AI RMF:  maturidade 3.0/5 (Definido)
```

Valores obtidos sobre dados sintéticos do próprio laboratório; não representam desempenho contra ataques ou mídia do mundo real.

---

## 🖼️ Evidências — dashboard

Painel visual consolidado gerado por [`scripts/generate_dashboard.py`](scripts/generate_dashboard.py):

<p align="center">
  <a href="results/dashboard_ml_security.png"><img src="results/dashboard_ml_security.png" width="100%" alt="Dashboard"></a><br>
  <sub>Trade-off de privacidade DP-SGD · Robustez adversarial · Detecção de voz clonada · Model inversion · Maturidade de governança.</sub>
</p>

---

## 🚀 Aplicações

- Material de estudo e demonstração de ML Security e prevenção a fraude por IA generativa;
- Base didática para threat modeling de pipelines de ML (MITRE ATLAS, OWASP ML Top 10);
- Exercícios de pentest e hardening em laboratório isolado.

---

## 🔭 Visão de Longo Prazo

```mermaid
flowchart TB
    a["Laboratório clássico (v1.0)"] --> b["ML Security & IA generativa (v2.x)"]
    b --> c["Notebooks, monitoramento e detectores (v2.3)"] --> d["Laboratório com VMs + cloud (v3.0)"]
```

| Versão | Escopo |
|---|---|
| v2.3 | notebooks por módulo · Evidently/whylogs · fine-tuning de detectores |
| v3.0 | laboratório interativo com VMs · integração cloud |

---

## 🗺️ Roadmap

- **v1.0** ✅ Laboratório clássico — notebooks e 6 módulos Python
- **v2.1** ✅ ML Security completo (FGSM/PGD, extraction, inversion, DP-SGD, MLSecOps), voz/imagem forense, governança, dashboard, testes E2E
- **v2.2** ✅ Clean-label poisoning, transferability + gradient masking, watermarking + activation clustering, anti-spoofing (ASVspoof), deepfake de vídeo + C2PA, phishing (URL/LLM-as-judge), controles antifraude + EU AI Act — **20/20 testes**
- **v2.3** ⏳ Planejada — Notebooks Jupyter por módulo · integração Evidently/whylogs · fine-tuning de detectores
- **v3.0** ⏳ Planejada — Laboratório interativo com VMs · integração cloud

---

## 🕓 Histórico e Mudanças

| Versão | Data | O que mudou |
|---|---|---|
| 1.0.0 | 2026-04-09 | Laboratório clássico: cibersegurança ofensiva/defensiva tradicional |
| 2.0.0 | 2026-09-16 | Nova seção ML Security & Adversarial ML e mídia sintética |
| 2.1.0 | 2026-09-16 | ML Security completo, testado (12/12) e com dashboard |
| 2.2.0 | 2026-09-16 | Cobertura técnica ampliada: 7 novos módulos, 20/20 testes E2E |

Detalhes em [CHANGELOG.md](CHANGELOG.md) e [VERSION.md](VERSION.md).

---

## 🔮 Próximos Passos

Concluídos na v2.2: ✅ clean-label poisoning · ✅ transferability + gradient masking · ✅ watermarking + activation clustering · ✅ anti-spoofing · ✅ deepfake de vídeo + C2PA · ✅ phishing por IA · ✅ controles antifraude + EU AI Act.

Próximos técnicos (v2.3): notebooks Jupyter por módulo, integração Evidently/whylogs e fine-tuning de detectores. Depois (v3.0): laboratório interativo com VMs e integração cloud.

---

## ▶️ Como rodar localmente — quickstart

```bash
# 1. Instalar dependências (testado em Python 3.10)
pip install -r requirements.txt

# 2. Rodar a suite de testes end-to-end (20 testes)
python scripts/test_e2e_ml_security.py

# 3. Gerar o dashboard visual
python scripts/generate_dashboard.py

# 4. Rodar um módulo isolado (cada um tem demo standalone)
python scripts/python/ml_security/differential_privacy.py
python scripts/python/synthetic_media/audio_detector.py
python scripts/python/governance/ai_risk_assessment.py
```

Cada módulo roda **standalone** e gera resultados em `results/`. O laboratório clássico (notebooks) exige VMs em rede Host-Only; comece por `notebooks/0_SETUP.ipynb`.

---

## 📁 Estrutura do repositório

```text
CyberLab/
├── scripts/
│   ├── python/
│   │   ├── ml_security/         # 10 módulos: poisoning, FGSM/PGD, DP-SGD…
│   │   ├── synthetic_media/     # voz, anti-spoofing, vídeo, ELA, forense
│   │   ├── governance/          # NIST AI RMF, ISO/IEC 42001, antifraude, EU AI Act
│   │   ├── malware/             # v1.0: ransomware + keylogger simulados
│   │   └── *.py                 # v1.0: scanner (Nmap), brute_force (Medusa), logs_analyzer
│   ├── test_e2e_ml_security.py  # suíte E2E (20 testes)
│   └── generate_dashboard.py    # dashboard visual
├── notebooks/                   # laboratório clássico: 0_SETUP + 10 etapas
├── docs/                        # 7 documentos técnicos
├── results/                     # saídas (JSON, PNG); só o dashboard é versionado
└── requirements.txt · CHANGELOG.md · VERSION.md · .env.example · LICENSE
```

Não versionado (ver [`.gitignore`](.gitignore)): `.env` e variantes locais, saídas em `results/` (exceto o dashboard), checkpoints de notebook, caches Python, builds e ambientes virtuais.

---

## 📚 Documentação

| Doc | Conteúdo |
|-----|----------|
| [`01_metodologia.md`](docs/01_metodologia.md) | Ciclo de vida do laboratório clássico |
| [`02_ataques_detalhes.md`](docs/02_ataques_detalhes.md) | Detalhes técnicos dos ataques |
| [`03_defesa_estrategia.md`](docs/03_defesa_estrategia.md) | Defense in depth |
| [`04_ml_security_threat_model.md`](docs/04_ml_security_threat_model.md) | MITRE ATLAS aplicado a ML |
| [`05_synthetic_media_detection.md`](docs/05_synthetic_media_detection.md) | Deepfake, voice cloning, texto |
| [`06_storytelling_v2.md`](docs/06_storytelling_v2.md) | A motivação por trás da v2.0 |
| [`07_owasp_ml_security_top10.md`](docs/07_owasp_ml_security_top10.md) | Matriz OWASP ML Top 10 |
| [`CHANGELOG.md`](CHANGELOG.md) · [`VERSION.md`](VERSION.md) | Histórico de versões |

---

## ⚠️ Limitações

- Todos os resultados de ML Security e mídia sintética usam dados sintéticos; não medem desempenho contra ataques reais;
- As implementações são didáticas (do zero em NumPy/scikit-learn), não substitutos das bibliotecas de produção citadas;
- O repositório não tem CI configurado: a contagem de 20/20 testes vem da execução local registrada no CHANGELOG;
- O laboratório clássico depende de VMs Host-Only preparadas localmente;
- Não há arquivo de licença no repositório.

---

## Status

🟡 **Em desenvolvimento — v2.2.0 com as duas frentes implementadas e 20/20 testes E2E; v2.3 e v3.0 planejadas.**

---

## Contexto / Observações

CyberLab — projeto de portfólio em cibersegurança & ML Security.
**⚠️ Ambiente controlado. Fins estritamente educacionais.** Nenhum sistema real é alvo; os casos públicos citados (Arup, LastPass) servem só de motivação.

---

## 🔗 Projetos Relacionados

| Projeto | Relação |
|---|---|
| [ThemisAI](https://github.com/Yuri-Fernando/ThemisAI) | plataforma de governança de IA com motor de Adversarial ML (`core/adversarial_ml/`) |
| [OOP_Project (VisionGuard)](https://github.com/Yuri-Fernando/OOP_Project) | adversarial computer vision (FGSM/PGD/patch) |
| [Self_Evolving_RL_PID-AGV](https://github.com/Yuri-Fernando/Self_Evolving_RL_PID-AGV) | robust / adversarial reinforcement learning |

---

## 🤖 Autor

**Yuri Fernando Dubbern**

Engenharia Elétrica · Ciência da Computação · Inteligência Artificial ·
Sistemas Embarcados · Projeto de Hardware · Pesquisa e Desenvolvimento

[LinkedIn](https://www.linkedin.com/in/yuridubbern) · [GitHub](https://github.com/Yuri-Fernando) · [Lattes](http://lattes.cnpq.br/7151392692642166) · [Linktree](https://linktr.ee/yuri.f.dubbern)

---

## Licença

MIT — ver [LICENSE](LICENSE).
